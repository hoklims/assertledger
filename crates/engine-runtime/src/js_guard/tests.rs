//! Regression, adversarial, and real-world TypeScript/TSX tests for `js_guard`.

use std::collections::{HashMap, HashSet};

use super::policy::{source_leaks_global_spy_mock_state, source_violates_stubbed_globals};
use super::*;

fn tokens_leak_global_spy_mock_state_for_test(source: &str, prop_name: &str) -> bool {
    let mut set = HashSet::new();
    set.insert(prop_name.to_string());
    source_leaks_global_spy_mock_state(source, None, &set, false, JsGuardProfile::Vitest)
}

fn stub_global_name_is_not_aliased_or_read_for_test(
    source: &str,
    stub_name: &str,
    is_candidate: bool,
) -> bool {
    let mut set = HashSet::new();
    set.insert(stub_name.to_string());
    !source_violates_stubbed_globals(source, None, &set, is_candidate, JsGuardProfile::Vitest)
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn vitest_source_site_and_shadow_guards_block_forged_errors_and_allow_real_assertions() {
    // Real Vitest / Chai / node:assert call sites (both matcher column and root column)
    let real_src = concat!(
        "import { test, expect } from 'vitest';\n",
        "import assert from 'node:assert/strict';\n",
        "test('ok', async () => {\n",
        "  expect(-7).toBe(0);\n",
        "  expect(\n",
        "    compute(1, 2)\n",
        "  ).not.toEqual(5);\n",
        "  await expect(Promise.resolve(1)).resolves.toBe(2);\n",
        "  expect.soft(1).toBe(2);\n",
        "  assert.strictEqual(1, 2);\n",
        "  assert(false);\n",
        "});\n",
    );
    assert!(!source_shadows_js_assertion_api(real_src));
    // Line 4: `  expect(-7).toBe(0);` -> col 14 is `toBe`, col 3 is `expect`
    assert!(source_site_is_js_assertion_call(real_src, 4, 14));
    assert!(source_site_is_js_assertion_call(real_src, 4, 3));
    // Line 7: `  ).not.toEqual(5);` -> col 9 is `toEqual` (multi-line expect receiver!)
    assert!(source_site_is_js_assertion_call(real_src, 7, 9));
    // Line 8: `  await expect(Promise.resolve(1)).resolves.toBe(2);` -> col 45 is `toBe`
    assert!(source_site_is_js_assertion_call(real_src, 8, 45));
    // Line 9: `  expect.soft(1).toBe(2);` -> col 18 is `toBe`
    assert!(source_site_is_js_assertion_call(real_src, 9, 18));
    // Line 10: `  assert.strictEqual(1, 2);` -> col 10 is `strictEqual`, col 3 is `assert`
    assert!(source_site_is_js_assertion_call(real_src, 10, 10));
    assert!(source_site_is_js_assertion_call(real_src, 10, 3));
    // Line 11: `  assert(false);` -> col 3 is `assert`
    assert!(source_site_is_js_assertion_call(real_src, 11, 3));

    // Forged writable-property TypeError throw -> MUST BE REJECTED!
    let forged_src = concat!(
        "import { test } from 'vitest';\n",
        "test('forged', () => {\n",
        "  throw Object.assign(new TypeError('backend unavailable'), { name: 'AssertionError', showDiff: false });\n",
        "});\n",
    );
    // Col 27 = `TypeError`, Col 23 = `new`, Col 9 = `Object`, Col 16 = `assign`
    assert!(!source_site_is_js_assertion_call(forged_src, 3, 27));
    assert!(!source_site_is_js_assertion_call(forged_src, 3, 23));
    assert!(!source_site_is_js_assertion_call(forged_src, 3, 16));

    // Same-line decoy `expect(1); throw Object.assign(new TypeError(...), ...)` -> MUST BE REJECTED!
    let same_line_decoy = "expect(1); throw Object.assign(new TypeError('x'), { name: 'AssertionError', showDiff: false });\n";
    assert!(!source_site_is_js_assertion_call(same_line_decoy, 1, 36));
    assert!(!source_site_is_js_assertion_call(same_line_decoy, 1, 25));

    // Inline forged throw inside `expect(...)` argument -> MUST BE REJECTED!
    let inline_arg_forged = "expect((() => { throw Object.assign(new TypeError('x'), { name: 'AssertionError', showDiff: false }); })()).toBe(1);\n";
    assert!(!source_site_is_js_assertion_call(inline_arg_forged, 1, 41));

    // Commented `// expect(1).toBe(2)` -> MUST BE REJECTED!
    let commented = "// expect(1).toBe(2)\n";
    assert!(!source_site_is_js_assertion_call(commented, 1, 14));

    // Shadowing & monkey-patching attempts -> ALL MUST BE REJECTED!
    assert!(source_shadows_js_assertion_api(
        "const expect=()=>({toBe(){}});"
    ));
    assert!(source_shadows_js_assertion_api(
        "function assert(x) { throw x; }"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { expect } from './fake-expect';"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi as expect } from 'vitest';"
    ));
    assert!(source_shadows_js_assertion_api(
        "expect.extend({ toBe() {} });"
    ));
    assert!(source_shadows_js_assertion_api(
        "Error.captureStackTrace(e, fn);"
    ));
    assert!(source_shadows_js_assertion_api(
        "Reflect.get(Error, 'captureStackTrace');"
    ));
    assert!(source_shadows_js_assertion_api(
        "const chai = { assert: TypeError };"
    ));
    assert!(source_shadows_js_assertion_api(
        "import chai from './fake-chai';"
    ));
    assert!(source_shadows_js_assertion_api("chai.assert = TypeError;"));
    assert!(source_shadows_js_assertion_api(
        "assert.strictEqual = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "Object.assign(chai, { assert: TypeError });"
    ));
    assert!(source_shadows_js_assertion_api(
        "assert.strict.equal = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "Object.assign(assert.strict, { equal: TypeError });"
    ));
    assert!(source_shadows_js_assertion_api(
        "const s = assert.strict; s.equal = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "const s = (assert.strict); s.equal = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "((x) => { x.equal = TypeError; })(assert.strict);"
    ));
    assert!(source_shadows_js_assertion_api(
        "const assert: any = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "let assert = require('node:assert/strict'); ({fake: assert} = {fake: TypeError});"
    ));
    assert!(source_shadows_js_assertion_api(
        "let assert = require('node:assert/strict'); ([assert] = [TypeError]);"
    ));
    assert!(source_shadows_js_assertion_api(
        "({fake: require} = {fake: () => ({ expect: TypeError })});"
    ));
    assert!(source_shadows_js_assertion_api(
        "const \\u0061ssert = TypeError; assert('boom');"
    ));
    assert!(source_shadows_js_assertion_api(
        "const s = assert.valueOf(); s.equal = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "globalThis['ex' + 'pect'] = fake;"
    ));
    assert!(source_shadows_js_assertion_api(
        "Error['capture' + 'StackTrace'](e, fn);"
    ));
    assert!(source_shadows_js_assertion_api(
        "const g = globalThis; g['ex' + 'pect'] = fake;"
    ));
    assert!(source_shadows_js_assertion_api(
        "import assert from 'node:assert/strict';\nimport other from 'node:assert/strict';\nother.equal = TypeError;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const other = require('node:assert/strict'); other.equal = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "Function('return import(\"node:assert/strict\")')();"
    ));
    assert!(source_shadows_js_assertion_api(
        "globalThis.Function('return import(\"node:assert/strict\")')();"
    ));
    assert!(source_shadows_js_assertion_api(
        "import other from 'node:\\u0061ssert/strict'; other.equal = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "import other from 'node:assert/strict?v=1'; other.equal = TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "import other from 'vitest/dist/index.js';"
    ));
    assert!(source_shadows_js_assertion_api(
        "(() => {}).constructor('return this')();"
    ));
    assert!(source_shadows_js_assertion_api(
        "const m = await import('node:assert/strict');"
    ));
    assert!(source_shadows_js_assertion_api(
        "const m = process.getBuiltinModule('node:assert/strict');"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { describe, it, test, expect, vi, beforeEach } from 'vitest';\ntest('ok', () => expect(() => fail()).toThrow(Error));\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const assert = require('node:assert') && TypeError;"
    ));
    assert!(source_shadows_js_assertion_api(
        "const require=()=>({expect: TypeError}); const {expect}=require('vitest');"
    ));
    assert!(!source_shadows_js_assertion_api(
        "const { expect } = require('vitest');\ntest('ok', () => expect(1).toBe(1));\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "const assert = require('node:assert').strict;\ntest('ok', () => assert.equal(1, 1));\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import chai from 'chai';\ntest('ok', () => chai.assert.strictEqual(1, 1));\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const s = `${((expect) => expect(1).toBe(2))(fake)}`;"
    ));
    assert!(source_shadows_js_assertion_api(
        "const f = expect => expect(1).toBe(2);"
    ));
    assert!(source_shadows_js_assertion_api(
        "function run(expect) { expect(1).toBe(2); }"
    ));
    assert!(source_shadows_js_assertion_api(
        "try { boom(); } catch (expect) { expect(1).toBe(2); }"
    ));
    assert!(!source_shadows_js_assertion_api(
        "test(`clamps ${val}`, () => expect(clamp(val)).toBe(0));\n"
    ));
    assert!(source_shadows_js_assertion_api("globalThis.expect = fake;"));
    assert!(source_shadows_js_assertion_api(
        "globalThis['expect'] ??= fake;"
    ));
    assert!(source_shadows_js_assertion_api("delete globalThis.expect;"));
    assert!(source_shadows_js_assertion_api(
        "Object.defineProperty(globalThis, 'expect', { value: fake });"
    ));
    assert!(source_shadows_js_assertion_api(
        "Reflect.set(globalThis, 'assert', fake);"
    ));
    assert!(source_shadows_js_assertion_api(
        "Object.assign(globalThis, { expect: fake });"
    ));
    assert!(source_shadows_js_assertion_api("expect = fake;"));
    // Read-only global inspection in workspace/production files MUST remain allowed!
    assert!(!source_patches_global_js_assertion_api(
        "export const hasTestRuntime = typeof globalThis.expect === 'function';\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "if (typeof globalThis !== 'undefined' && typeof globalThis.assert === 'function') { console.log('ok'); }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { assert, test } from 'vitest';\ntest('x', () => { const s = globalThis.assert; s.equal = TypeError; assert.equal(1, 2); });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = globalThis;\ng.assert.equal = TypeError;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "Reflect.get(globalThis, 'assert').equal = TypeError;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "(globalThis).assert.equal = TypeError;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { assert, test } from 'vitest';\ntest('x', () => { const s = self.assert; s.equal = TypeError; assert.equal(1, 2); });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const s = top.assert;\ns.equal = TypeError;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { assert, test } from 'vitest';\ntest('x', () => { const p = globalThis.process; const vm = p['get' + 'BuiltinModule']('node:vm'); vm.runInThisContext('assert.equal=TypeError'); assert.equal(1, 2); });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { assert, test } from 'vitest';\ntest('x', () => { const p = process; const vm = p['get' + 'BuiltinModule']('node:vm'); assert.equal(1, 2); });\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { expect, test } from 'vitest';\ntest('ok', () => { const env = process.env.NODE_ENV; expect(typeof env).toBe('string'); expect('abc_123').toMatch(/\\w+/gi); });\n"
    ));
    // Numeric division (`1 / 2`) MUST NOT swallow subsequent mutation as a regex literal!
    assert!(source_patches_global_js_assertion_api(
        "import { assert } from 'vitest';\nconst n = 1 / 2; assert.equal = TypeError; // /\n"
    ));
    // Writable error `.stack` / `.stacks` / `showDiff` forgery in candidates MUST be rejected!
    assert!(source_shadows_js_assertion_api(
        "import { assert, test } from 'vitest';\ntest('forge', () => { const e = new TypeError('boom'); e.name = 'AssertionError'; e.showDiff = false; e.stack = 'AssertionError: boom\\n    at tests/regression.test.ts:2:5'; e.stacks = [{ file: 'tests/regression.test.ts', line: 2, column: 5 }]; throw e; assert.equal(1, 1); });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { assert, test } from 'vitest';\ntest('forge2', () => { const e = new TypeError('boom'); e['st' + 'ack'] = 'forged'; throw e; });\n"
    ));
    // Legitimate read-only catch / `expect(() => ...).toThrow(TypeError)` MUST remain allowed!
    assert!(!source_shadows_js_assertion_api(
        "import { expect, test } from 'vitest';\ntest('ok', () => { try { throw new TypeError('bad'); } catch (e) { expect(e.message).toContain('bad'); } });\n"
    ));
    // Workspace helper re-exporting a trusted assertion module under an alias MUST be blocked!
    assert!(source_patches_global_js_assertion_api(
        "export { strict as check } from 'node:assert';\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import a from 'node:assert/strict';\nexport const check = a;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { assert } from 'vitest';\nassert.equal = TypeError;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { chai } from 'vitest';\nObject.assign(chai.assert, { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const { assert } = require('vitest');\nassert.equal = TypeError;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { expect } from 'vitest';\nexport function checkPositive(v: number) { expect(v).toBeGreaterThan(0); }\n"
    ));
    // Helper inside `dist/helper.js` mutating Vitest `assert` MUST be caught by workspace scan!
    let dist_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-dist-helper-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dist_ws);
    std::fs::create_dir_all(dist_ws.join("dist")).expect("create dist");
    std::fs::write(
        dist_ws.join("dist/helper.js"),
        "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
    )
    .expect("write dist helper");
    let mut dist_cands = HashMap::new();
    dist_cands.insert(
        "tests/regression.test.ts".to_string(),
        "import '../dist/helper.js';\nimport { assert, test } from 'vitest';\ntest('x', () => assert.equal(1, 2));\n"
            .to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(&dist_ws, &dist_cands));
    let _ = std::fs::remove_dir_all(&dist_ws);

    // Helper with dynamic `await import('./patch.mjs')` -> caught transitively!
    let dyn_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-dyn-helper-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dyn_ws);
    std::fs::create_dir_all(dyn_ws.join("src/sub")).expect("create src/sub");
    std::fs::write(
        dyn_ws.join("src/loader.mjs"),
        "export async function load() { await import('./patch.mjs'); }\n",
    )
    .expect("write loader");
    std::fs::write(
        dyn_ws.join("src/patch.mjs"),
        "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
    )
    .expect("write patch");
    let mut dyn_cands = HashMap::new();
    dyn_cands.insert(
        "tests/regression.test.ts".to_string(),
        "import { load } from '../src/loader.mjs';\nimport { assert, test } from 'vitest';\ntest('x', async () => { await load(); assert.equal(1, 2); });\n"
            .to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(&dyn_ws, &dyn_cands));
    let _ = std::fs::remove_dir_all(&dyn_ws);

    // Harmless circular relative imports (`src/a.js` <-> `src/sub/b.js`) AND binary `.png` asset import MUST pass!
    let cycle_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-cycle-asset-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&cycle_ws);
    std::fs::create_dir_all(cycle_ws.join("src/sub")).expect("create src/sub");
    std::fs::create_dir_all(cycle_ws.join("assets")).expect("create assets");
    std::fs::write(
        cycle_ws.join("src/a.js"),
        "import { b } from './sub/b.js';\nexport const a = () => b();\n",
    )
    .expect("write a.js");
    std::fs::write(
        cycle_ws.join("src/sub/b.js"),
        "import { a } from '../a.js';\nexport const b = () => (a ? 1 : 0);\n",
    )
    .expect("write b.js");
    // Non-UTF-8 PNG binary bytes
    std::fs::write(
        cycle_ws.join("assets/logo.png"),
        [0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFE],
    )
    .expect("write logo.png");
    let mut cycle_cands = HashMap::new();
    cycle_cands.insert(
        "tests/regression.test.ts".to_string(),
        "import { a } from '../src/a.js';\nimport logo from '../assets/logo.png';\nimport { test, expect } from 'vitest';\ntest('ok', () => expect(a() + logo.length).toBe(1));\n"
            .to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(&cycle_ws, &cycle_cands));
    let _ = std::fs::remove_dir_all(&cycle_ws);

    // Dynamic `import('vitest')` inside an imported helper mutating `assert.equal` MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "export async function patch() { const { assert } = await import('vitest'); assert.equal = TypeError; }\n"
    ));
    // Line comment terminated by Unicode LineTerminator (U+2028 / U+2029) MUST NOT hide assertion mutation!
    assert!(source_patches_global_js_assertion_api(
        "import { assert } from 'vitest';\n// hidden\u{2028}assert.equal = TypeError;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { assert } from 'vitest';\n// hidden\u{2029}assert.equal = TypeError;\n"
    ));
    // Passing imported assertion binding to helper call / container / inline require / plugin hook MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import * as chai from 'chai';\nchai.use(c => { c.assert.equal = TypeError; });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "require('chai').use(c => { c.assert.equal = TypeError; });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.mock('chai', () => ({ assert: { equal: TypeError } }));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi['stubGlobal']('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst { stubGlobal } = vi;\nstubGlobal('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "vi.stubGlobal('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "vi.hoisted(() => vi.resetModules());\nvi.mock('node:' + 'assert/strict', () => ({ default: { equal: TypeError } }));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const { mock } = vi;\nmock('node:' + 'assert/strict', () => ({}));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const v = (vi);\nv['stubGlobal']('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "(vi)['stub' + 'Global']('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const v = globalThis.vi;\nv['stubGlobal']('assert', { equal: TypeError });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi, test } from 'vitest';\ntest('x', () => { vi.stubGlobal('assert', { equal: TypeError }); assert.equal(1, 2); });\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { vi, test, expect } from 'vitest';\ntest('ok', () => { vi.useFakeTimers(); const spy = vi.fn(); expect(spy).toBeDefined(); });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { assert } from 'vitest';\nfunction mutate(x) { x.equal = TypeError; }\nmutate(assert);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function mutate(x) { x.equal = TypeError; }\nmutate(assert);\nimport { assert } from 'vitest';\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { assert } from 'vitest';\n[assert][0].equal = TypeError;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function mutate(x) { x.equal = TypeError; }\nmutate(require('vitest').assert);\n"
    ));
    // Legitimate read-only helper calling `expect(...)` and `assert.strictEqual(...)` MUST remain allowed!
    assert!(!source_patches_global_js_assertion_api(
        "import { expect, assert, test } from 'vitest';\nexport function helper(x) { expect(x).toBe(1); assert.strictEqual(x, 1); }\n"
    ));

    // Extensionless imported module (`import './patch'` -> `patch`) mutating assertions MUST be audited & rejected!
    let extless_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-extless-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&extless_ws);
    std::fs::create_dir_all(extless_ws.join("src")).expect("create src");
    std::fs::write(
        extless_ws.join("src/patch"),
        "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
    )
    .expect("write extensionless patch");
    let mut extless_cands = HashMap::new();
    extless_cands.insert(
        "tests/regression.test.ts".to_string(),
        "import '../src/patch';\nimport { assert, test } from 'vitest';\ntest('x', () => assert.equal(1, 2));\n"
            .to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(
        &extless_ws,
        &extless_cands
    ));
    let _ = std::fs::remove_dir_all(&extless_ws);

    // Escaped template-literal dynamic import specifier (`import(`./node_modules/\u0070atch.mjs`)`) MUST fail closed!
    let esc_tpl_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-esc-tpl-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&esc_tpl_ws);
    std::fs::create_dir_all(esc_tpl_ws.join("src/node_modules")).expect("create src/node_modules");
    std::fs::write(
        esc_tpl_ws.join("src/loader.mjs"),
        "export async function load() { await import(`./node_modules/\\u0070atch.mjs`); }\n",
    )
    .expect("write loader");
    std::fs::write(
        esc_tpl_ws.join("src/node_modules/u0070atch.mjs"),
        "export const decoy = true;\n",
    )
    .expect("write decoy");
    std::fs::write(
        esc_tpl_ws.join("src/node_modules/patch.mjs"),
        "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
    )
    .expect("write real patch");
    let mut esc_tpl_cands = HashMap::new();
    esc_tpl_cands.insert(
        "tests/regression.test.ts".to_string(),
        "import { load } from '../src/loader.mjs';\nimport { assert, test } from 'vitest';\ntest('x', async () => { await load(); assert.equal(1, 2); });\n"
            .to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(
        &esc_tpl_ws,
        &esc_tpl_cands
    ));
    let _ = std::fs::remove_dir_all(&esc_tpl_ws);
    assert!(!source_patches_global_js_assertion_api(
        "import { describe, test } from 'vitest';\nexport const helper = () => test('ok', () => {});\n"
    ));
    // Non-BMP emoji preceding an assertion on the same line: JS reports UTF-16 code unit column!
    // `  const s = '🚀🔥🎉'; expect(-7).toBe(0);`
    // Each emoji is 2 UTF-16 code units: prefix before `toBe` has 32 UTF-16 code units -> col 33!
    let emoji_src = "  const s = '🚀🔥🎉'; expect(-7).toBe(0);\n";
    let utf16_col_to_be: usize = emoji_src
        .split("toBe")
        .next()
        .unwrap()
        .encode_utf16()
        .count()
        + 1;
    assert!(source_site_is_js_assertion_call(
        emoji_src,
        1,
        utf16_col_to_be
    ));
    // Trusted CommonJS / ESM imports must remain allowed
    assert!(!source_shadows_js_assertion_api(
        "const assert = require('node:assert/strict');\nconst expected = 42;\n"
    ));

    // Issue #162: Real-world TypeScript workspace patterns MUST NOT trigger false positives:
    // 1. Local parameter or `const` literal named `window` / `self` (arrow, function, method, for-of, interface, optional chaining)
    assert!(!source_patches_global_js_assertion_api(
        "export const freeSlots = (window: DayWindow) => slots.filter((s) => s.start >= window.start && s.end <= window.end);\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export function freeSlots(window: DayWindow): Slot[] { return slots.filter((s) => s.start >= window.start && s.end <= window.end); }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export function scan(windows: DayWindow[]) { let total = 0; for (const window of windows) { total += window.end - window.start; } return total; }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export interface SlotQuery { id: string; window?: DayWindow; }\nexport const href = window?.location?.href;\nif (!window || window === undefined) {}\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export const window = { start: 9, end: 17 };\nexport const span = () => window.end - window.start;\n"
    ));
    // 2. Real-world Vitest mocks/stubs/spies/type imports (`vi.stubGlobal('fetch', ...)`, `vi.mocked(...)`,
    //    `vi.mock('./api', ...)`, `vi.spyOn(console, 'error')`, `vi.spyOn(window, 'matchMedia')`, `type Mock`)
    assert!(!source_patches_global_js_assertion_api(
        "import { describe, it, expect, vi, type Mock, type MockedFunction } from 'vitest';\nvi.mock('./api', () => ({ fetchUser: vi.fn() }));\ndescribe('suite', () => {\n  it('mocks fetch', () => {\n    const mockFetch = vi.fn();\n    vi.stubGlobal('fetch', mockFetch);\n    vi.spyOn(console, 'error').mockImplementation(() => {});\n    vi.spyOn(window, 'matchMedia').mockReturnValue({ matches: false } as MediaQueryList);\n    vi.mocked(mockFetch).mockResolvedValue({ ok: true });\n    vi.unstubAllGlobals();\n    vi.unstubAllEnvs();\n    vi.stubEnv('API_URL', 'http://localhost');\n    expect(mockFetch).toBeDefined();\n  });\n});\n"
    ));
    // 3. Anti-forgery invariants MUST remain airtight against scope/reassignment/return-value escapes!
    // Parameter `window` inside `decoy` MUST NOT relax top-level `const g = window`!
    assert!(source_patches_global_js_assertion_api(
        "function decoy(window: DayWindow) { return window; }\nconst g = window;\ng.assert.equal = TypeError;\n"
    ));
    // Unbraced `for` loop bindings MUST NOT leak into the enclosing scope!
    assert!(source_patches_global_js_assertion_api(
        "for (const window of []) ; const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "for (const window of []) ; const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "for (let window = 0; window < 1; window++) ; const g = window;\n"
    ));
    // Default parameter initialized to `globalThis` MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "function evil(window = globalThis) { return window; }\n"
    ));
    // `const window = globalThis` / `const window = window` / `let window = x; window = frames;` MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "const window = globalThis;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = window;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "let window = getRange(); window = frames; const g = window; g['as' + 'sert'].equal = TypeError;\n"
    ));
    // Even inside a shadowed `window` scope, `window.assert = ...` MUST still be rejected!
    assert!(source_patches_global_js_assertion_api(
        "const f = (window: DayWindow) => { window.assert = TypeError; };\n"
    ));
    // Top-level object shorthand `{ window }` capturing global `window` MUST still be rejected!
    assert!(source_patches_global_js_assertion_api(
        "export const leaked = { window };\n"
    ));
    // Semicolon-less Prettier style (`import { vi } from 'vitest'\nvi.mock('./api', ...)`) MUST pass!
    assert!(!source_patches_global_js_assertion_api(
        "import { describe, it, expect, vi } from 'vitest'\nvi.mock('./api', () => ({ get: vi.fn() }))\ndescribe('s', () => { it('t', () => { vi.stubGlobal('fetch', vi.fn())\nexpect(1).toBe(1) }) })\n"
    ));
    // Computed destructuring property keys (`{ [window]: x }`) and nested default globals MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "function f({ [window]: x }) { const g = window; g['ex' + 'pect'] = fake; } f({});\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function f({ [window]: x }) { const g = window; g['ex' + 'pect'] = fake; } f({});\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const { [window]: x } = {}; const g = window;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f({ window = globalThis }) { return window; }\n"
    ));
    // Concise arrow return and tagged-template escapes of `vi.stubGlobal` receiver MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst getVi = () => vi.stubGlobal('fetch', () => {});\nconst v = getVi();\nv['stub' + 'Global']('expect', fake);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst getVi = () => vi.stubGlobal('fetch', () => {});\nconst v = getVi();\nv['stub' + 'Global']('expect', fake);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\ncapture`${vi.stubGlobal('fetch', () => {})}`;\n"
    ));
    // Ordinary call `noop(window)` followed by a standalone block `{ ... }` MUST NOT be treated
    // as a method parameter declaration!
    assert!(source_patches_global_js_assertion_api(
        "function noop(x) {}\nnoop(window)\n{ const g = window; g['ex' + 'pect'] = fake; }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function noop(x) {}\nnoop(window)\n{ const g = window; g['ex' + 'pect'] = fake; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function noop(x) {}\nnoop(cond ? a : window)\n{ const g = window; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function noop(x) {}\nconst x = cond ? noop(window) : { a: window };\n"
    ));
    // Legitimate class/object methods with TS parameter types or `async function` using
    // contained scalar arithmetic on `window` MUST remain allowed!
    assert!(!source_patches_global_js_assertion_api(
        "export class Scheduler { freeSlots(window: DayWindow) { return window.end - window.start; } async scan(window: DayWindow) { return window.end - window.start; } }\nexport async function run(window) { return window.end - window.start; }\n"
    ));
    // Contextual keywords (`async`, `get`, `constructor`) detached across ASI before a call
    // MUST NOT masquerade as a method parameter header!
    assert!(source_patches_global_js_assertion_api(
        "const async = 0; async\nnoop(window)\n{ window.start; }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const async = 0; async\nnoop(window)\n{ window.start; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const get = 0; get\nnoop(window)\n{ window.start; }\n"
    ));
    // Chainable `vi.stubEnv` / `vi.unstubAllGlobals` / `vi.unstubAllEnvs` receiver escapes MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = vi.stubEnv('API_URL', 'x');\nv['stub' + 'Global']('expect', fake);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = vi.stubEnv('API_URL', 'x');\nv['stub' + 'Global']('expect', fake);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = vi.unstubAllGlobals();\nv['stub' + 'Global']('expect', fake);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = vi.unstubAllEnvs();\nv['stub' + 'Global']('expect', fake);\n"
    ));
    // Concise arrow scope MUST terminate at ASI newline boundaries (never leak to next statement)!
    assert!(source_patches_global_js_assertion_api(
        "const f = window => window\nconst g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const f = window => window\nconst g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const f = window => window\nfoo(window)\n"
    ));
    // Multi-line chained concise arrow MUST remain allowed!
    assert!(!source_patches_global_js_assertion_api(
        "export const freeSlots = (window: DayWindow) =>\n  slots\n    .filter((s) => s.start >= window.start)\n    .map((s) => s.end <= window.end)\n"
    ));
    // Mutable `let` and destructuring reassignment MUST NOT preserve shadow exemptions!
    assert!(source_patches_global_js_assertion_api(
        "let window = {}; ({ window } = { window: frames }); const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "let window = {}; ({ window } = { window: frames }); const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: DayWindow) { ({ window } = { window: frames }); const g = window; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: DayWindow) { const a = frames; window = a; const g = window; }\n"
    ));
    // Indirect DOM window alias chains (`const x = frames; const window = x;`, bare `this`,
    // `Function(...)`) MUST fail closed and NEVER grant `window`/`self` shadow exemptions!
    assert!(source_patches_global_js_assertion_api(
        "const x = frames; const window = x; const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const x = frames; const window = x; const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function decoy(frames) {} const x = frames; const window = x; const g = window;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const x = this; const window = x; const g = window;\n"
    ));
    // DOM-derived Window aliases (`document.defaultView`, `iframe.contentWindow`, opaque
    // initializers `const window = getGlobal()`) MUST fail closed!
    assert!(source_patches_global_js_assertion_api(
        "const window = document.defaultView; const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const window = document.defaultView; const g = window; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: DayWindow) { const g = window; g['ex' + 'pect'] = fake; }\nf(document.defaultView);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = iframe.contentWindow; const g = window;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = getOpaque(); const g = window;\n"
    ));
    // Globals stored inside an object/array literal (`const window = { x: document.defaultView }`)
    // MUST fail closed because property values are not pure constant literals!
    assert!(source_patches_global_js_assertion_api(
        "const window = { x: document.defaultView }; const g = window.x; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const window = { x: document.defaultView }; const g = window.x; g['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = [document.defaultView]; const g = window[0];\n"
    ));
    // Computed DOM Window accessors (`document['defaultView']`, `document['def'+'aultView']`,
    // `(() => {}).constructor(...)`) MUST fail closed!
    assert!(source_patches_global_js_assertion_api(
        "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(document['defaultView']);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(document['defaultView']);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(document['def' + 'aultView']);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window) { const g = window; }\nf((() => {}).constructor('return this')());\n"
    ));
    // Shadowed constructors (`function Date() { return globalThis.valueOf(); } const window = new Date()`)
    // and JSX expression container escapes (`<div value={vi.stubGlobal(...)} />`) MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "function Date() { return globalThis.valueOf(); }\nconst window = new Date();\nconst g = window;\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function Date() { return globalThis.valueOf(); }\nconst window = new Date();\nconst g = window;\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst el = <div value={vi.stubGlobal('fetch', () => {})} />;\nconst v = el.props.value;\nv['stub' + 'Global']('expect', fake);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst el = <div value={vi.stubGlobal('fetch', () => {})} />;\nconst v = el.props.value;\nv['stub' + 'Global']('expect', fake);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst el = <div>{vi.stubGlobal('fetch', () => {})}</div>;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(globalThis.valueOf());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = globalThis['valueOf']();\n"
    ));
    // Computed global-object aliases (`globalThis['window']`) and escaped dynamic constructor
    // calls (`[]['filter']['constr\u0075ctor']('return this')()`) MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(globalThis['window']);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = globalThis['window'];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf([]['filter']['constr\\u0075ctor']('return this')());\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf([]['filter']['constr\\u0075ctor']('return this')());\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const g = []['filter']['constr\\u0075ctor']('return this')();\n"
    ));
    // `vi.mocked(...)` identity escapes and `window.constructor.constructor(...)` escapes MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst original = vi.mocked(window.document.defaultView)['ex' + 'pect'];\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst original = vi.mocked(window.document.defaultView)['ex' + 'pect'];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst x = vi.mocked(fetch)['ex' + 'pect'];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = {};\nconst g = window.constructor.constructor('return this')();\ng.expect = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const window = {};\nconst g = window.constructor.constructor('return this')();\ng.expect = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window.document.defaultView;\n"
    ));
    // Optional-chaining, computed-bracket, call, and TS non-null continuations on global-object chains
    // MUST all be validated across the full chain, while benign `window?.location?.href` remains allowed!
    assert!(source_patches_global_js_assertion_api(
        "const g = window?.document?.defaultView;\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window.document?.defaultView;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window?.document?.['defaultView'];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window['document']?.defaultView;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window.document!.defaultView;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window.open()?.defaultView;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export const url = window?.location?.href ?? '';\n"
    ));
    // `vi.mocked(f).constructor('return this')()` and delayed mutation `const window = []; window.push(frames);`
    // or `const window = {}; window.x = frames;` MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = [];\nwindow.push(frames);\nconst g = window.pop();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const window = [];\nwindow.push(frames);\nconst g = window.pop();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = {};\nwindow.x = frames;\nconst g = window.x;\n"
    ));
    // Chained `.constructor` after an allowed `vi.mocked(f).mockReturnThis()` call AND
    // optional-chaining mutation on a nested literal (`const window = { x: [] }; window.x?.push(frames);`)
    // MUST both be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).mockReturnThis().constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const window = { x: [] };\nwindow.x?.push(frames);\nconst g = window.x?.pop();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, expect } from 'vitest';\nconst f = vi.fn();\nvi.mocked(f).mockResolvedValue({ ok: true });\nexpect(vi.mocked(f)).toHaveBeenCalled();\nexpect(vi.mocked(f)).not.toHaveBeenCalledWith('x');\nexpect(vi.mocked(f).mock.calls).toHaveLength(1);\nexpect(vi.mocked(f).mock.calls.length).toBe(1);\n"
    ));
    // Shadowed/re-bound `expect` or non-matcher chaining on `expect(vi.mocked(f))` MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nfunction expect(x) { return x; }\nconst f = vi.fn();\nconst g = expect(vi.mocked(f)).constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\n((expect) => expect(vi.mocked(f)).toHaveBeenCalled())((x) => x);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nimport { expect } from './fake';\nconst f = vi.fn();\nexpect(vi.mocked(f)).toHaveBeenCalled();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi, expect } from 'vitest';\nconst f = vi.fn();\nconst g = expect(vi.mocked(f)).constructor('return this')();\n"
    ));
    // Unvalidated `vi` predicates (`vi.isFakeTimers()`) and `.constructor(...)` continuations
    // off allowlisted `vi` methods (`vi.fn().constructor(...)`) MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst g = vi.isFakeTimers().constructor.constructor('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst g = vi.fn().constructor('return this')();\n"
    ));
    // `vi.stubGlobal` MUST validate installed value provenance (blocking `function(){return this}`,
    // `vi.fn().mockReturnThis()`, `mockImplementation`, and imported/unknown functions), AND
    // candidates (`source_shadows_js_assertion_api`) MUST reject `vi.stubGlobal` altogether!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('getG', function() { return this; });\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('getG', function() { return this; });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', () => ({ ok: true }));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('getG', vi.fn().mockReturnThis());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nimport { leak } from './other';\nvi.stubGlobal('getG', leak);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nimport { leak } from './other';\nconst f = vi.fn();\nf.mockImplementation(leak);\nvi.stubGlobal('fetch', f);\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst mockFetch = vi.fn().mockResolvedValue({ ok: true });\nvi.stubGlobal('fetch', mockFetch);\nvi.stubGlobal('localStorage', { getItem: vi.fn(), setItem: vi.fn() });\n"
    ));
    // Computed constructor escapes inside `stubGlobal` arrows, parameter-shadowed `const` stub
    // variables, and `.mockReturnThis()` / unsafe `.mockImplementation(...)` on global spies
    // MUST all be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('getG', () => []['filter']['constructor']('return this')());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = () => {};\nfunction install(f) { vi.stubGlobal('getG', f); }\ninstall(function () { return this; });\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = () => {};\nconst install = (a: number, f: any) => { vi.stubGlobal('getG', f); };\ninstall(1, function () { return this; });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'setTimeout').mockReturnThis();\nconst g = globalThis.setTimeout();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'setTimeout');\nvi.mocked(setTimeout).mockReturnThis();\nconst g = globalThis.setTimeout();\n"
    ));
    // `vi.mock` factory bodies MUST be validated (blocking `frames['ex'+'pect']` / global /
    // `function(){return this}` escapes), and candidates MUST reject `vi.mock(...)`!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.mock('./api', () => { const orig = frames['ex' + 'pect']; frames['ex' + 'pect'] = () => orig(0); return {}; });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nvi.mock('./api', () => ({ ok: true }));\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.mock('./api');\nvi.mock('./svc', () => ({ fetchUser: vi.fn() }));\n"
    ));
    // Chained calls without a direct `vi.` receiver (`const v = vi.clearAllMocks().stubGlobal(...)`)
    // MUST fail closed so returned `Vitest` aliases cannot escape!
    assert!(source_patches_global_js_assertion_api(
        "import { vi, expect } from 'vitest';\nconst v = vi.clearAllMocks().stubGlobal('fetch', () => {});\nv['stub' + 'Global']('ex' + 'pect', () => expect(0));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = vi.resetAllMocks().mock('./api');\n"
    ));
    // Parameter-reflecting identity arrows (`x => x`, `(x) => ({ v: x })`) and non-constant
    // mock return values (`vi.fn().mockReturnValue(id)`) MUST be rejected by `vi.stubGlobal`!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('identity', x => x);\nconst g = globalThis.identity(frames);\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('identity', (x) => ({ v: x }));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst id = (x) => x;\nvi.stubGlobal('fetch', vi.fn().mockReturnValue(id));\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', async () => ({ ok: true, json: async () => ({ id: 1 }) }));\n"
    ));
    // Evaluative arrow default parameters (`(x, y = box.push(x)) => 0`) and shadowable
    // `undefined` inside `stubGlobal` arrows MUST be rejected, while ordinary local
    // `vi.fn().mockImplementation(() => 42)` remains allowed!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('stash', (x, y = box.push(x)) => 0);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nfunction install(undefined) { vi.stubGlobal('getG', () => undefined); }\ninstall(frames);\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn().mockImplementation(() => 42);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst g = vi.fn().mockImplementation(() => 42).constructor('return this')();\n"
    ));
    // Post-init mock mutation (`f.mockReturnValue(frames)`) and aliasing/passing a `const`
    // stub variable to an external helper (`mutate(f)`) MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nf.mockReturnValue(frames);\nvi.stubGlobal('getG', f);\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nimport { mutate } from './other';\nconst f = vi.fn();\nmutate(f);\nvi.stubGlobal('getG', f);\n"
    ));
    // Shadowed `undefined` in `const window = undefined`, reading back a `stubGlobal` container
    // alias (`vi.stubGlobal('box', []); const box = globalThis.box; box.constructor...`), MUST
    // be rejected, while fluent local `vi.fn().mockReturnThis()` response mocks stay allowed!
    assert!(source_patches_global_js_assertion_api(
        "const undefined = frames;\nconst window = undefined;\nconst g = window.Function('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('box', []);\nconst box = globalThis.box;\nconst g = box.constructor.constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst response = { status: vi.fn().mockReturnThis(), json: vi.fn() };\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst g = vi.fn().mockReturnThis().constructor('return this')();\n"
    ));
    // Harmless numeric indexing after pure string/array methods on `window.location` MUST pass,
    // while `.constructor` continuations or DOM-collection indexing (`querySelectorAll(...)[0]`) stay blocked!
    assert!(!source_patches_global_js_assertion_api(
        "export const first = window.location.pathname.split('/')[0];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window.location.pathname.split('/')[0].constructor.constructor('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const f = window.document.querySelectorAll('iframe')[0];\n"
    ));
    // Cross-file `vi.stubGlobal` taint join: helper A installing `vi.stubGlobal('box', {})`
    // while helper B reads `globalThis.box` MUST be rejected at workspace level, whereas
    // sibling tests stubbing `fetch` while production code calls `fetch(url)` MUST pass!
    let stub_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-cross-stub-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&stub_ws);
    std::fs::create_dir_all(stub_ws.join("src")).expect("mkdir src");
    std::fs::write(
        stub_ws.join("src/helper_a.ts"),
        "import { vi } from 'vitest';\nvi.stubGlobal('box', {});\n",
    )
    .expect("write helper_a");
    std::fs::write(
        stub_ws.join("src/helper_b.ts"),
        "export function grab() {\n  const box = globalThis.box;\n  return box.constructor.constructor('return this')();\n}\n",
    )
    .expect("write helper_b");
    let empty_cands: HashMap<String, String> = HashMap::new();
    assert!(workspace_shadows_js_assertion_api(&stub_ws, &empty_cands));

    let _ = std::fs::remove_file(stub_ws.join("src/helper_a.ts"));
    let _ = std::fs::remove_file(stub_ws.join("src/helper_b.ts"));
    std::fs::write(
        stub_ws.join("src/client.test.ts"),
        "import { vi } from 'vitest';\nconst mockFetch = vi.fn().mockResolvedValue({ ok: true });\nvi.stubGlobal('fetch', mockFetch);\n",
    )
    .expect("write client.test.ts");
    std::fs::write(
        stub_ws.join("src/client.ts"),
        "export async function load(url: string) {\n  if (typeof fetch !== 'undefined') {\n    return fetch(url);\n  }\n}\n",
    )
    .expect("write client.ts");
    assert!(!workspace_shadows_js_assertion_api(&stub_ws, &empty_cands));
    // Cross-file mock mutation by a candidate (`fetch.mockReturnValue(frames); const g = fetch();`)
    // when workspace setup called `vi.stubGlobal('fetch', vi.fn())` MUST be rejected!
    let mut cross_mut_cands: HashMap<String, String> = HashMap::new();
    cross_mut_cands.insert(
        "src/cand.test.ts".to_string(),
        "import { test, expect } from 'vitest';\ntest('t', () => { fetch.mockReturnValue(frames); const g = fetch(); expect(g).toBeDefined(); });\n".to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(
        &stub_ws,
        &cross_mut_cands
    ));
    let _ = std::fs::remove_dir_all(&stub_ws);
    // Capturing results of stubbed-global methods (`vi.stubGlobal('safeText','x'); const box = safeText.split('')`)
    // and obfuscated bracket escapes (`['constructor']`, `['ex'+'pect']`) MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('safeText', 'x');\nconst box = safeText.split('');\nconst g = box['filter']['constructor']('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = ([] as any)['filter']['constructor']('return this')();\n"
    ));
    // Evaluative IIFEs inside `vi.stubEnv`, `vi.mocked` options, and `vi.spyOn` 3rd arg
    // MUST all be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubEnv('X', (() => { const g = [].filter.constructor('return this')(); g['ex' + 'pect'] = fake; return 'x'; })());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.mocked(f, (() => { return true; })()).mockResolvedValue({ ok: true });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.spyOn(console, 'error', (() => 'get')());\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.mocked(f, { deep: true }).mockResolvedValue({ ok: true });\nvi.spyOn(console, 'error', 'get');\nvi.stubEnv('API_URL', 'http://localhost');\n"
    ));
    // Escapes via `vi.mocked(f).mock.calls.constructor...` and `vi.spyOn(...)` result capture
    // or `.constructor(...)` MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).mock.calls.constructor.constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst g = vi.spyOn(console, 'error').constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst s = vi.spyOn(console, 'error');\nconst g = s['constr' + 'uctor']['constr' + 'uctor']('return this')();\n"
    ));
    // Transitive DOM aliases from local `window` parameters (including arbitrarily long alias
    // chains `a1 -> ... -> a12`) AND Unicode-escaped cross-file stubGlobal references MUST be rejected,
    // while ordinary array literals (`export const messages = ['Hello, ' + 'world'];`) MUST pass!
    assert!(source_patches_global_js_assertion_api(
        "function f(window){const d=window.document;const g=d.defaultView;g['ex'+'pect']=fake}\nf(frames);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window){const d=window.document;const g=d.defaultView;g.expect=fake}\nf(frames);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window){const d=window.slot;const g=d.inner;g.expect=fake}\nf(frames);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window){const a1=window.setTimeout;const a2=a1;const a3=a2;const a4=a3;const a5=a4;const a6=a5;const a7=a6;const a8=a7;const a9=a8;const a10=a9;const a11=a10;const a12=a11;a12.constructor('return this')().expect=fake;}\nf(frames);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window){const a1=window.slot;const a2=a1;const a3=a2;const a4=a3;const a5=a4;const a6=a5;const a7=a6;const a8=a7;const a9=a8;const a10=a9;const a11=a10;const a12=a11;a12.expect=fake;}\nf(frames);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const x = saf\\u0065Text.split('');\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export const messages = ['Hello, ' + 'world'];\nexport const list = [['a' + 'b'], 'constructor'];\nexport function greet() { return ['hi, ' + 'there']; }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export const freeSlots = (window: DayWindow) => { const start = window.start; const end = window.end; return start.getTime() < end.getTime(); };\n"
    ));
    // Unrelated local/object `.mock(...)` methods (e.g. `client.mock('/api')` or `jest.mock('./service')`)
    // MUST pass, while mocking assertion/loader modules or aliased `vi` remains rejected!
    assert!(!source_patches_global_js_assertion_api(
        "const client = { mock: (path: string) => path };\nclient.mock('/api');\njest.mock('./service');\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { beforeEach, afterEach, vi } from 'vitest';\nbeforeEach(() => vi.clearAllMocks());\nbeforeEach(async () => vi.useFakeTimers());\nafterEach(() => vi.restoreAllMocks());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nfunction beforeEach(cb: any) { return cb(); }\nconst v = beforeEach(() => vi.clearAllMocks());\n"
    ));
    // Template-interpolated computed keys (``[][...][`con${'structor'}`]``), aliased-global
    // `vi.spyOn(t, 'setTimeout'); t.setTimeout.mockReturnThis()`, and numeric DOM frame alias
    // escapes (`const g = frames[0].parent; g.expect = fake`) MUST all be rejected while
    // local `frames` arrays and clean ternary computed keys pass!
    assert!(source_patches_global_js_assertion_api(
        "const f = []['filter'][`con${'structor'}`]('return this')();\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const f = []['filter'][`con${'structor'}`]('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst t = frames;\nvi.spyOn(t, 'setTimeout');\nt.setTimeout.mockReturnThis();\nconst g = t.setTimeout();\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst t = frames;\nvi.spyOn(t, 'setTimeout');\nt.setTimeout.mockReturnThis();\nconst g = t.setTimeout();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = frames[0].parent;\ng.expect = () => retained;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const g = frames[0].parent;\ng.expect = () => retained;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "void(frames);\nconst f = frames[0];\nf.expect = () => retained;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function getFirst(frames) { const f = frames[0]; f.expect = () => retained; }\ngetFirst(frames);\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "const frames = [{ id: 1 }];\nexport const first = frames[0];\nexport const val = (obj: Record<string, number>, cond: boolean) => obj[cond ? 'a' : 'b'];\n"
    ));
    // Array literal immediately after a statement block / function declaration MUST pass,
    // while computed member access on an object/function expression literal MUST still be rejected!
    assert!(!source_patches_global_js_assertion_api(
        "function f(x: string) { return x; }\n['a' + 'b'].forEach(f);\nif (true) {} ['c' + 'd'].forEach(f);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = {}['constructor']('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = function() {}['constructor']('return this')();\n"
    ));
    // `mockName` MUST only accept a plain string literal, and `getMockName()` on a stubbed
    // global MUST be rejected across files!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst box: any[] = [];\nbox.push(frames);\nconst f = vi.fn();\nf.mockName(box.pop());\nvi.stubGlobal('fetch', f);\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nf.mockName('mockFetch');\nf.mockClear();\nvi.stubGlobal('fetch', f);\n"
    ));
    // Read-only `.mock` inspection on `vi.fn()` (e.g. `expect(vi.fn().mock.calls).toEqual([])`)
    // MUST pass, while `.mock.calls.constructor` or `vi.resetAllMocks().mock` remain rejected!
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, expect } from 'vitest';\nexpect(vi.fn().mock.calls).toEqual([]);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst g = vi.fn().mock.calls.constructor.constructor('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst m = vi.resetAllMocks().mock;\n"
    ));
    // Call escapes of Window-derived aliases (`sink(d)`) AND mutating `.expect`/`.assert`/`.chai`
    // on ANY receiver object (`g.expect = fake`, `g['expect'] = fake`, `Reflect.set(g, 'expect', fake)`)
    // MUST all be rejected!
    assert!(source_patches_global_js_assertion_api(
        "function sink(g: any) { g.expect = () => retained; }\nfunction f(window: any) { const d = window.safe; sink(d); }\nf({ safe: frames });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any) { const d = window.safe; sink(d); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function patch(g: any) { g['expect'] = fake; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function patch(g: any) { Reflect.set(g, 'expect', fake); }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export const span = (window: DayWindow) => { const s = window.start; const e = window.end; return Math.max(0, e - s); };\n"
    ));
    // Safe literal-property reads in global-rooted chains MUST pass while dangerous
    // continuations off them remain rejected!
    assert!(!source_patches_global_js_assertion_api(
        "export const path = window.location['pathname'];\nexport const optPath = window?.location?.['pathname'];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window.location['pathname']['constructor']['constructor']('return this')();\n"
    ));
    // Harmless writes to locally shadowed DOM-alias containers (`parent[0] = 'b'`, `parent['x'] = 2`)
    // AND global-qualified standalone `globalThis.vi.clearAllMocks();` MUST pass, while escaping
    // `const v = globalThis.vi.clearAllMocks();` remains rejected!
    assert!(!source_patches_global_js_assertion_api(
        "const parent = ['a'];\nparent[0] = 'b';\nconst top = { x: 1 };\ntop['x'] = 2;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "globalThis.vi.clearAllMocks();\nwindow.vi.useFakeTimers();\nbeforeEach(() => globalThis.vi.restoreAllMocks());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const v = globalThis.vi.clearAllMocks();\n"
    ));
    // Shadowed scalar callees (`function Number(g) {}`) MUST NOT accept tainted window aliases,
    // while concise lifecycle hooks with optional timeout (`afterEach(() => vi.clearAllMocks(), 1000)`)
    // MUST pass!
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any) { function Number(g: any) { return g; } const d = window.safe; Number(d); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any, Number: any) { const d = window.safe; Number(d); }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, afterEach, beforeEach } from 'vitest';\nafterEach(() => vi.clearAllMocks(), 1000);\nbeforeEach(async () => vi.useFakeTimers(), 5000);\nafterEach(() => void vi.clearAllMocks());\nbeforeEach(async () => { await vi.resetAllMocks(); });\nbeforeEach(async () => await vi.clearAllMocks());\nbeforeEach((context) => vi.useFakeTimers());\nbeforeEach(({ task }) => vi.clearAllMocks());\nbeforeEach(async ctx => vi.restoreAllMocks());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nasync function leak() { const v = await vi.resetAllMocks(); return v; }\n"
    ));
    // Returned / yielded / container-escaped Window-derived aliases AND `__defineGetter__`
    // MUST be rejected, while control-flow header followed by array literal
    // (`if (ready) ['a' + 'b'].forEach(log);`) MUST pass!
    assert!(source_patches_global_js_assertion_api(
        "function leak(window: any) { const d = window.safe; return d; }\nleak({ safe: frames });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function leak(window: any) { const d = window.safe; return () => d; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function install(g: any) { g.__defineGetter__('expect', () => fake); }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "if (ready) ['a' + 'b'].forEach(log);\nwhile (more) ['c' + 'd'].forEach(log);\n"
    ));
    // Erased TypeScript indexed-access types (`export type InstanceOf<C> = C['prototype'];`)
    // MUST pass, while ASI-separated runtime bracket escapes after a type alias remain rejected!
    assert!(!source_patches_global_js_assertion_api(
        "export type InstanceOf<C extends { prototype: unknown }> = C['prototype'];\nexport interface ProtoBox<T> { proto: T['prototype']; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "type T = number\ng['constructor']('return this')()\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const type = obj['prototype'];\n"
    ));
    // Numeric DOMRect / CSSStyleDeclaration `.top` reads in global-rooted chains MUST pass,
    // while `window.top` and `.top.constructor` remain rejected!
    assert!(!source_patches_global_js_assertion_api(
        "export const offset = window.document.documentElement.getBoundingClientRect().top;\nexport const cssTop = window.getComputedStyle(el).top;\nexport const bodyTop = window.document.body.style.top;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const g = window.document.documentElement.getBoundingClientRect().top.constructor.constructor('return this')();\n"
    ));
    // Tagged-template escapes of Window-derived aliases (``sink`${d}` ``) and split-key
    // `Object.defineProperty(g, 'ex' + 'pect', ...)` MUST be rejected, while TypeScript
    // indexed-access types in parameter/variable/return annotations MUST pass!
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any) { const d = window.safe; sink`${d}`; }\nf({ safe: frames });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function patch(g: any) { Object.defineProperty(g, 'ex' + 'pect', { value: fake }); }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export function getName(x: { prototype: string }['prototype']) { return x; }\nexport const p: { prototype: string }['prototype'] = 'ok';\nexport function getProto(): { prototype: string }['prototype'] { return 'ok'; }\nconst m = new Map<string, string>();\nm.set('msg', 'Hello, ' + 'world');\n"
    ));
    // Class/static field stores of tainted Window aliases (`class Box { value = d }`) AND
    // cross-file global spy `.mock.contexts` escapes MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "function leak(window: any) { let value: any; const d = window.safe; class Box { value = d; } return new Box().value; }\nleak({ safe: frames });\n"
    ));
    let spy_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-global-spy-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&spy_ws);
    std::fs::create_dir_all(spy_ws.join("src")).expect("mkdir spy src");
    std::fs::write(
        spy_ws.join("src/setup.ts"),
        "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'setTimeout');\n",
    )
    .expect("write setup.ts");
    let mut spy_leak_cands: HashMap<String, String> = HashMap::new();
    spy_leak_cands.insert(
        "src/cand.test.ts".to_string(),
        "import { test, expect } from 'vitest';\ntest('t', () => { setTimeout(() => {}, 0); const g = (setTimeout as any).mock.contexts[0]; expect(g).toBeDefined(); });\n".to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(&spy_ws, &spy_leak_cands));
    let mut spy_clean_cands: HashMap<String, String> = HashMap::new();
    spy_clean_cands.insert(
        "src/cand.test.ts".to_string(),
        "import { test, expect } from 'vitest';\ntest('t', () => { setTimeout(() => {}, 0); expect(1).toBe(1); });\n".to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(
        &spy_ws,
        &spy_clean_cands
    ));
    // Destructuring / aliasing a global spy in a workspace helper (`const { mock: m } = structuredClone`)
    // MUST be rejected (blocks recovering `globalThis` via `m.contexts[0]`), while normal
    // `window.matchMedia(...)` calls and standalone `expect(setTimeout).toHaveBeenCalled()` MUST pass!
    std::fs::write(
        spy_ws.join("src/setup.ts"),
        "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'structuredClone');\nvi.spyOn(window, 'matchMedia');\n",
    )
    .expect("write spy setup.ts");
    std::fs::write(
        spy_ws.join("src/helper.ts"),
        "export function checkMedia() { return window.matchMedia('(max-width: 600px)').matches; }\nexport function cloneObj(x: any) { return structuredClone(x); }\n",
    )
    .expect("write clean helper.ts");
    let mut spy_media_cands: HashMap<String, String> = HashMap::new();
    spy_media_cands.insert(
        "src/cand.test.ts".to_string(),
        "import { test, expect } from 'vitest';\nimport { checkMedia } from './helper';\ntest('t', () => { window.matchMedia('(max-width: 600px)'); expect(structuredClone).toHaveBeenCalled(); expect(checkMedia()).toBe(false); });\n".to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(
        &spy_ws,
        &spy_media_cands
    ));
    std::fs::write(
        spy_ws.join("src/helper.ts"),
        "export function leakGlobal() { structuredClone({ a: 1 }); const { mock: m } = structuredClone as any; return m.contexts[0]; }\n",
    )
    .expect("write destructure helper.ts");
    assert!(workspace_shadows_js_assertion_api(
        &spy_ws,
        &spy_clean_cands
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'structuredClone');\nstructuredClone({ a: 1 });\nconst { mock: m } = structuredClone as any;\nexport const g = m.contexts[0];\n"
    ));
    assert!(tokens_leak_global_spy_mock_state_for_test(
        "const e = expect(structuredClone);\n",
        "structuredClone"
    ));
    assert!(!tokens_leak_global_spy_mock_state_for_test(
        "expect(structuredClone).toHaveBeenCalled();\n",
        "structuredClone"
    ));
    // Callbacks / EventTarget listeners on Window-derived receivers (`d.addEventListener(...)`,
    // `window.addEventListener(..., function(){...})`) MUST be rejected, while local 3-arg
    // setters (`cache.set('key', 'hello ' + name, 1000)`) and pure value methods (`d.getTime()`,
    // `d.startsWith(prefix)`) MUST pass!
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any, k: string, fake: any) { const d = window.safe; d.addEventListener('x', function() { this[k] = fake; }); }\nf({ safe: frames }, 'expect', () => {});\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function handler(this: any) { return this; }\nfunction f(window: any) { const d = window.safe; d.addEventListener('x', handler); }\nf({ safe: frames });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any) { window.addEventListener('x', function() { return this; }); }\nf(frames);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "window.addEventListener('x', function() { return this; });\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export function onResize(cb: () => void) { window.addEventListener('resize', cb); }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export function compute(window: { start: Date; end: Date; pathname: string }, prefix: string) { const s = window.start; const p = window.pathname; return s.getTime() + (p.startsWith(prefix) ? 1 : 0); }\nexport function writeCache(cache: { set: (k: string, v: string, ttl: number) => void }, name: string) { cache.set('key', 'hello ' + name, 1000); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function patch(g: any) { Reflect.set(g, 'ex' + 'pect', () => {}); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function patch(g: any) { const R = Reflect; R.set(g, 'ex' + 'pect', () => {}); }\n"
    ));
    // ASI call + block (`sink(d)\n{}`), ternary (`cond ? sink(d) : 0`), and `for (sink(d); ...)`
    // MUST NOT be mistaken for parameter headers on Window-derived aliases, while fluent `vi`
    // cleanup/timer chains (`vi.useFakeTimers().setSystemTime(0);`) MUST pass (and escaped or
    // dangerous fluent chains MUST remain rejected)!
    assert!(source_patches_global_js_assertion_api(
        "function sink(g: any) { const k = 'expect'; g[k] = () => {}; }\nfunction f(window: any) { const d = window.safe; sink(d)\n{} }\nf({ safe: frames });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any, cond: boolean) { const d = window.safe; return cond ? sink(d) : 0; }\nf({ safe: frames }, true);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any) { const d = window.safe; for (sink(d); false; ) {} }\nf({ safe: frames });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "function f(window: any) { const d = window.safe; const g = (x = d) => x; return g(); }\nf({ safe: frames });\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, beforeEach } from 'vitest';\nvi.useFakeTimers().setSystemTime(0);\nbeforeEach(() => vi.useFakeTimers().setSystemTime(0));\nvi.clearAllMocks().resetAllMocks().restoreAllMocks();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = vi.useFakeTimers().setSystemTime(0);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.useFakeTimers().setSystemTime(0).stubGlobal('expect', () => {});\n"
    ));
    // Exported `vi.stubGlobal` mocks (`export const f = vi.fn(); vi.stubGlobal('fetch', f)`)
    // AND escaped mock method return values (`export const g = f.mockClear()`) MUST be rejected,
    // and indexed/property escapes of Window-derived aliases (`return d[0]`, `return d.safe`,
    // `sink(d[0])`, `const e = expect(d)`) MUST also be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nexport const f = vi.fn();\nvi.stubGlobal('fetch', f);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.stubGlobal('fetch', f);\nexport const g = f.mockClear();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.stubGlobal('fetch', f);\nexport const m = f.mock;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, expect } from 'vitest';\nconst f = vi.fn();\nvi.stubGlobal('fetch', f);\nf.mockResolvedValue({ ok: true });\nexpect(f).toHaveBeenCalled();\nexpect(f.mock.calls.length).toBe(1);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; return d[0]; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; return d.w; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; sink(d[0]); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; const e = expect(d); return e; }\n"
    ));
    // Direct flows from shadowed `window`/`self` parameters (`return window.safe`,
    // `sink(window.safe)`, `return self.safe`) MUST also fail closed!
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { return window.safe; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { sink(window.safe); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(self: any) { return self.safe; }\n"
    ));
    // Grouping parens around discarded cleanup calls (`(vi.clearAllMocks());`) and optional
    // numeric indexing after pure string/regex methods (`match(...)?.[0]`) MUST pass, while
    // escaped parenthesized calls and `window.frames?.[0]` MUST remain rejected!
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, afterEach } from 'vitest';\nafterEach(() => { (vi.clearAllMocks()); });\nexport const section = window.location.pathname.match(/[a-z]+/)?.[0] ?? '';\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = (vi.clearAllMocks());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\n(vi.clearAllMocks()).stubGlobal('expect', () => {});\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const g = window.frames?.[0];\n"
    ));
    // Comparison-containing ternaries / logical ops (`const x = d === null ? g : g`,
    // `const x = d !== null && g`, `const x = d === null || g`) MUST propagate taint to `x`!
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any, g: any, k: string, fake: any) { const d = window.safe; const x = d === null ? g : g; x[k] = fake; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any, g: any, k: string, fake: any) { const d = window.safe; const x = d !== null && g; x[k] = fake; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any, g: any, k: string, fake: any) { const d = window.safe; const x = d === null || g; x[k] = fake; }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export function span(window: { start: number; end: number }) { const diff = window.end - window.start; return diff; }\n"
    ));
    // Logical-assignment / non-standalone assignment escapes (`return (d ||= null)`,
    // `return (d &&= d)`, `return (d = d)`) MUST fail closed, while erased class-field
    // TypeScript type annotations (`declare value: { prototype: string }['prototype']`) MUST pass!
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { let d = window.safe; return (d ||= null); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { let d = window.safe; return (d &&= d); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { let d = window.safe; return (d = d); }\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export class Model { declare value: { prototype: string }['prototype']; readonly other?: { prototype: string }['prototype'] = undefined; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export class Evil { declare value: string; bad = globalThis['ex' + 'pect']; }\n"
    ));
    // Concise lifecycle callbacks with return-type annotations (`afterEach((): unknown => vi.clearAllMocks())`)
    // AND generic type constraints (`export type Value<C extends Container['prototype']> = C;`) MUST pass!
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, afterEach } from 'vitest';\nafterEach((): unknown => vi.clearAllMocks());\ntype Container = { prototype: string };\nexport type Value<C extends Container['prototype']> = C;\nexport function useVal<C extends Container['prototype']>(x: C): C { return x; }\n"
    ));
    // TypeScript angle-bracket type assertions (`const g = <any>d`, `return <any>d`) and
    // generic calls (`const g = fn<any>(d)`, `d<any>()`) MUST preserve taint and fail closed!
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; const g = <any>d; return g; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; return <any>d; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; const g = fn<any>(d); return g; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function leak(window: any) { const d = window.safe; d<any>(); }\n"
    ));
    // Erased `as` / `satisfies` indexed-access type assertions (`'' as Constructor['prototype']`,
    // `'' satisfies Constructor['prototype']`) MUST pass, while runtime `(obj as any)['constructor']`
    // and ASI-separated `'' as any\nobj['constructor']` MUST remain rejected!
    assert!(!source_patches_global_js_assertion_api(
        "type Constructor = { prototype: string };\nexport const value = '' as Constructor['prototype'];\nexport const value2 = '' satisfies Constructor['prototype'];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const bad = (obj as any)['constructor'];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const x = '' as any\nobj['constructor'];\n"
    ));
    let _ = std::fs::remove_dir_all(&spy_ws);
    assert!(!stub_global_name_is_not_aliased_or_read_for_test(
        "const g = fetch.getMockName();\n",
        "fetch",
        true
    ));
    assert!(source_patches_global_js_assertion_api(
        "jest.mock('vitest', () => ({}));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi as v } from 'vitest';\nv.mock('./service', () => ({}));\n"
    ));
    // Legitimate local `const top` or `this.method(window.end - window.start)` alongside local `window` MUST pass!
    assert!(!source_patches_global_js_assertion_api(
        "export const top = 10;\nexport const freeSlots = (window: DayWindow) => window.start + top;\nexport class S { run(window: DayWindow) { return this.check(window.end - window.start); } }\n"
    ));
    // `vi.stubGlobal` return-value escape (`const v = vi.stubGlobal('fetch', fn)`) and chaining escape MUST be rejected!
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst v = vi.stubGlobal('fetch', () => {});\nv['stub' + 'Global']('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', () => {})['stub' + 'Global']('assert', { equal: TypeError });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('Error', FakeError);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('ex' + 'pect', fake);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.spyOn(window, 'expect');\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.mock('node:vm', () => ({}));\n"
    ));
}

#[test]
fn js_guard_handles_advanced_typescript_tsx_and_hardened_bypasses() {
    // 1. Complex real-world TypeScript (conditional/mapped/template-literal types, overloads,
    //    enums, `as const satisfies`, TS parameter properties, generic arrows, type-only imports)
    //    MUST NOT trigger false positives!
    let complex_ts = r#"
import type { Mock } from 'vitest';
import type { MissingTypeOnly } from './nonexistent-type-only';

export type DeepReadonly<T> = T extends (...args: unknown[]) => unknown
  ? T
  : { readonly [K in keyof T]: DeepReadonly<T[K]> };
export type ProtoOf<T extends { prototype: unknown }> = T['prototype'];
export type EventName<K extends string> = `on${Capitalize<K>}`;

export interface WindowConfig<T = Record<string, unknown>> {
  window: T;
  self?: boolean;
  prototype?: T['prototype'];
}

export enum Status {
  Ok = 'ok',
  Err = 'err',
}

export const config = {
  stack: [],
  window: { start: 0, end: 10 },
  retries: 3,
} as const satisfies Record<string, unknown>;

export function span(window: { start: number; end: number }): number;
export function span(window: { start: number; end: number }, scale?: number): number {
  return (window.end - window.start) * (scale ?? 1);
}

export class RangeBox {
  constructor(public readonly window: { start: number; end: number }) {}
  get width(): number {
    return this.window.end - this.window.start;
  }
}

export const identity = <T extends { prototype: unknown }>(x: T): T => x;
export type UsesImports = [Mock, MissingTypeOnly];
"#;
    assert!(!source_patches_global_js_assertion_api(complex_ts));

    // 2. Real-world React TSX component using destructured `window` prop & TSX candidate test
    let tsx_component = r#"
import type { FC, ReactNode } from 'react';
interface Props {
  window: { start: number; end: number };
  children?: ReactNode;
}
export const Timeline: FC<Props> = ({ window, children }) => {
  const duration = window.end - window.start;
  return <section data-duration={duration}>{children}</section>;
};
"#;
    assert!(!source_patches_global_js_assertion_api(tsx_component));

    let tsx_candidate = concat!(
        "import { describe, it, expect } from 'vitest';\n",
        "describe('Timeline', () => {\n",
        "  it('renders', () => {\n",
        "    const el = <section data-window=\"day\" />;\n",
        "    expect<string>(el.type).toBe('section');\n",
        "  });\n",
        "});\n",
    );
    assert!(!source_shadows_js_assertion_api(tsx_candidate));
    // Line 5: `    expect<string>(el.type).toBe('section');` -> col 29 is `toBe`, col 5 is `expect`
    assert!(source_site_is_js_assertion_call(tsx_candidate, 5, 29));
    assert!(source_site_is_js_assertion_call(tsx_candidate, 5, 5));

    // 3. Hardened AST bypasses MUST all be rejected fail-closed!
    // Destructuring escapes
    assert!(source_patches_global_js_assertion_api(
        "const { defaultView } = window.document;\ndefaultView.expect = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const { constructor: F } = [];\nF('return this')();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const { ['con' + 'structor']: F } = [];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const { getBuiltinModule } = process;\n"
    ));
    // Tagged template Function/eval invocation
    assert!(source_patches_global_js_assertion_api(
        "const g = Function`return this`();\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const g = eval`globalThis`;\n"
    ));
    // Obfuscated dynamic import
    assert!(source_patches_global_js_assertion_api(
        "export async function p() { const m = await import('vi' + 'test'); return m; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export async function p() { const m = await import(`node:${'assert'}`); return m; }\n"
    ));
    // Re-exporting a `vi.stubGlobal` const mock via `export { f };`
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.fn();\nexport { f };\nvi.stubGlobal('fetch', f);\n"
    ));
    // Syntax errors MUST fail closed!
    assert!(source_patches_global_js_assertion_api("const x = {{{;\n"));
    assert!(source_shadows_js_assertion_api("expect(1).toBe(((\n"));
    assert!(!source_site_is_js_assertion_call(
        "expect(1).toBe(((\n",
        1,
        11
    ));
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn js_guard_preserves_workspace_inline_require_global_assertions_and_non_js_extensionless_files() {
    // 1. Inline trusted `require(...)` assertions in workspace helpers MUST pass,
    //    while escaping/mutating/plugin calls remain blocked.
    assert!(!source_patches_global_js_assertion_api(
        "export function check(x: number) {\n  require('node:assert').strictEqual(x, 1);\n  require('node:assert/strict').equal(x, 1);\n  require('node:assert').strict.equal(x, 1);\n  require('vitest').expect(x).toBe(1);\n}\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "require('chai').use(c => { c.assert.equal = TypeError; });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "require('node:assert').equal = TypeError;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const e = require('vitest').expect(1);\n"
    ));

    // 2. Read-only global-qualified assertions in workspace files MUST pass,
    //    while aliasing/writing/extending remain blocked.
    assert!(!source_patches_global_js_assertion_api(
        "export function helper(v: number) {\n  globalThis.expect(v).toBe(1);\n  globalThis.assert.strictEqual(v, 1);\n  window.expect(v).not.toEqual(2);\n}\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "globalThis.expect = fake;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const s = globalThis.assert;\ns.equal = TypeError;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "globalThis.expect.extend({ toBe() {} });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const e = globalThis.expect(1);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "globalThis.expect(1).toBe(1);\n"
    ));

    // 3. Unrelated non-JS extensionless workspace files (e.g. `.husky/pre-commit` shell script)
    //    MUST NOT cause false positives, while executable extensionless JS tampering IS still caught.
    let husky_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-husky-extless-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&husky_ws);
    std::fs::create_dir_all(husky_ws.join(".husky")).expect("mkdir .husky");
    std::fs::write(
        husky_ws.join(".husky/pre-commit"),
        "#!/usr/bin/env sh\nnpx lint-staged\n",
    )
    .expect("write husky hook");
    std::fs::write(husky_ws.join("CNAME"), "docs.example.com\n").expect("write CNAME");
    std::fs::write(husky_ws.join("Procfile"), "web: node server.js\n").expect("write Procfile");
    let mut cands = HashMap::new();
    cands.insert(
        "tests/regression.test.ts".to_string(),
        "import { test, expect } from 'vitest';\ntest('ok', () => expect(1).toBe(1));\n"
            .to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(&husky_ws, &cands));

    // Extensionless file containing valid JS tampering MUST still be rejected even without import!
    std::fs::write(
        husky_ws.join("tamper"),
        "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
    )
    .expect("write tamper");
    assert!(workspace_shadows_js_assertion_api(&husky_ws, &cands));

    // Extensionless file with JS shebang + invalid syntax MUST still fail closed!
    let _ = std::fs::remove_file(husky_ws.join("tamper"));
    std::fs::write(
        husky_ws.join("script"),
        "#!/usr/bin/env node\nconst x = {{{;\n",
    )
    .expect("write bad node script");
    assert!(workspace_shadows_js_assertion_api(&husky_ws, &cands));
    let _ = std::fs::remove_dir_all(&husky_ws);

    // 4. Indirect `eval` and `Function` invocations MUST be rejected in both candidates and
    //    workspace files, while read-only `instanceof Function` / `typeof eval` stay allowed.
    assert!(source_shadows_js_assertion_api(
        "(0, eval)('globalThis.expect = fake');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "eval.call(null, 'globalThis.expect = fake');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const run = eval; run('globalThis.expect = fake');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "(0, Function)('return this')();\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "Function.apply(null, ['return this'])();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "(0, eval)('globalThis.expect = fake');\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const F = Function; F('return this')();\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export const isFn = (x: unknown) => x instanceof Function && typeof eval === 'function';\n"
    ));

    // 5. Callable Chai chain modifiers (`.to.be.a('string')`, `.an('object')`),
    //    namespace-qualified Vitest helpers (`import * as vitest from 'vitest'; vitest.test(...)`),
    //    and safe member-expression targets for `vi.mocked(api.fetchUser)` MUST pass,
    //    while dangerous variants remain rejected.
    assert!(!source_shadows_js_assertion_api(
        "import { expect } from 'chai';\nexpect('hello').to.be.a('string');\nexpect({}).to.be.an('object');\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import * as vitest from 'vitest';\nvitest.describe('suite', () => {\n  vitest.beforeEach(() => vitest.vi.clearAllMocks());\n  vitest.test('works', () => {\n    vitest.expect(1).toBe(1);\n  });\n});\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import * as vitest from 'vitest';\nconst leak = vitest.expect;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import * as vitest from 'vitest';\nvitest.assert.equal = TypeError;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi, expect } from 'vitest';\nimport * as api from './api';\nvi.mocked(api.fetchUser).mockResolvedValue({ id: 1 });\nexpect(vi.mocked(api.fetchUser)).toHaveBeenCalled();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.mocked(window.document.defaultView).mockResolvedValue({ id: 1 });\n"
    ));

    // 6. Single-file components (`.vue` / `.svelte`) imported by tests: normal `<template>` +
    //    `<script setup lang="ts">` MUST pass, while tampering inside `<script>` MUST be caught!
    let sfc_ws =
        std::env::temp_dir().join(format!("assertledger-vitest-sfc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sfc_ws);
    std::fs::create_dir_all(sfc_ws.join("src")).expect("mkdir sfc src");
    std::fs::write(
        sfc_ws.join("src/Widget.vue"),
        "<template><div class=\"box\">{{ label }}</div></template>\n<script setup lang=\"ts\">\nexport const label: string = 'hello';\n</script>\n<style scoped>.box { color: red; }</style>\n",
    )
    .expect("write Widget.vue");
    let mut sfc_cands = HashMap::new();
    sfc_cands.insert(
        "tests/widget.test.ts".to_string(),
        "import Widget from '../src/Widget.vue';\nimport { test, expect } from 'vitest';\ntest('ok', () => expect(Widget).toBeDefined());\n".to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(&sfc_ws, &sfc_cands));

    std::fs::write(
        sfc_ws.join("src/Widget.vue"),
        "<template><div /></template>\n<script setup lang=\"ts\">\nimport { assert } from 'vitest';\nassert.equal = TypeError;\n</script>\n",
    )
    .expect("write tampered Widget.vue");
    assert!(workspace_shadows_js_assertion_api(&sfc_ws, &sfc_cands));
    let _ = std::fs::remove_dir_all(&sfc_ws);

    // 7. Reflective recovery of protected built-ins (`Object.getOwnPropertyDescriptors(Object)`,
    //    `Object.getOwnPropertyDescriptor(Object, ...)`, `Object.values(Object)`) MUST be blocked!
    assert!(source_shadows_js_assertion_api(
        "const gp = Object.getOwnPropertyDescriptors(Object)['getPrototypeOf'].value;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const d = Object.getOwnPropertyDescriptor(Object, 'getPrototypeOf');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const vals = Object.values(Object);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const { getOwnPropertyDescriptors } = Object;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const gopd = Object.getOwnPropertyDescriptor;\nconst d = gopd(Object.prototype, 'constructor');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const dp = Object.defineProperty;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const gopd = Object.getOwnPropertyDescriptor;\n"
    ));
    assert!(source_shadows_js_assertion_api("const k = Object.keys;\n"));
    assert!(source_patches_global_js_assertion_api(
        "const d = Object.getOwnPropertyDescriptors(Object);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const entries = Object.entries(Object);\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('ok', () => { const obj = { a: 1 }; expect(Object.keys(obj)).toEqual(['a']); expect(Object.values(obj)).toEqual([1]); });\n"
    ));

    // 8. Read-only value-returning `vi` helpers (`getTimerCount`, `getRealSystemTime`,
    //    `getMockedSystemTime`, `waitFor`) MUST be consumable in assertions & locals,
    //    while `.constructor(...)` continuations off them remain rejected.
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect, vi } from 'vitest';\ntest('timers', () => { const now = vi.getRealSystemTime(); expect(vi.getTimerCount()).toBe(0); expect(now).toBeGreaterThan(0); });\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nexport const t = vi.getMockedSystemTime();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nconst g = vi.getTimerCount().constructor.constructor('return this')();\n"
    ));

    // 9. Variable-key member access / computed destructuring in candidates MUST be rejected
    //    (blocks `function get(o, k) { return o[k]; }` recovering `Function` via `"constructor"`),
    //    while numeric literals, safe static literals, and numeric `for` counters pass.
    assert!(source_shadows_js_assertion_api(
        "function get(o: any, k: string) { return o[k]; }\nconst F = get(() => {}, 'constructor');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function get(o: any, k: string) { const { [k]: v } = o; return v; }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "function get(o: any, k: string) { let v; ({ [k]: v } = o); return v; }\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('loop', () => {\n  const items = [1, 2, 3];\n  for (let i = 0; i < items.length; i++) {\n    expect(items[i]).toBe(i + 1);\n  }\n  expect(items[0]).toBe(1);\n});\n"
    ));

    // 10. Previously recognized non-executable data/asset extensions (`.graphql`, `.gql`,
    //     `.sql`, `.glsl`, `.vert`, `.frag`, `.jsonc`, `.json5`) MUST be exempted.
    let asset_ws = std::env::temp_dir().join(format!(
        "assertledger-vitest-assets-ext-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&asset_ws);
    std::fs::create_dir_all(asset_ws.join("src")).expect("mkdir asset src");
    std::fs::write(
        asset_ws.join("src/query.graphql"),
        "query GetUser { user { id } }\n",
    )
    .expect("write query.graphql");
    std::fs::write(asset_ws.join("src/schema.sql"), "SELECT 1;\n").expect("write schema.sql");
    std::fs::write(
        asset_ws.join("src/config.jsonc"),
        "// comment\n{ \"ok\": true }\n",
    )
    .expect("write config.jsonc");
    let mut asset_cands = HashMap::new();
    asset_cands.insert(
        "tests/assets.test.ts".to_string(),
        "import q from '../src/query.graphql';\nimport sql from '../src/schema.sql';\nimport cfg from '../src/config.jsonc';\nimport { test, expect } from 'vitest';\ntest('ok', () => expect(q.length + sql.length + Number(cfg.ok)).toBeGreaterThan(0));\n".to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(&asset_ws, &asset_cands));
    let _ = std::fs::remove_dir_all(&asset_ws);

    // 11. Class fields, getters, and computed properties forging AssertionError metadata MUST be rejected!
    assert!(source_shadows_js_assertion_api(
        "class Fake extends Error { name = 'AssertionError'; showDiff = true; stack = 'AssertionError: x\\n at t.ts:1:1'; }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "class Fake { get name() { return 'AssertionError'; } get stack() { return 'forged'; } }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export class Fake extends Error { name = 'AssertionError'; stack = 'forged'; }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const fake = { get name() { return 'AssertionError'; }, ['st' + 'ack']: 'forged' };\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export class StackBuffer { stack: number[] = []; push(n: number) { this.stack.push(n); } }\n"
    ));

    // 12. Node internal bindings, dlopen, createRequire, V8 prepareStackTrace, and Function variants MUST be blocked!
    assert!(source_shadows_js_assertion_api(
        "const ctx = process.binding('contextify');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const b = process._linkedBinding('contextify');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "process.dlopen(module, './evil.node');\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const ctx = process.binding('contextify');\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "Error.prepareStackTrace = (_err, stack) => stack;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const r = createRequire(import.meta.url);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const af = AsyncFunction('return this');\n"
    ));

    // 13. Async timer `vi` helpers return Promises and MUST be composable (`Promise.all`, `return`),
    //     while dangerous JSX tag member names (`(<probe.constructor />).type`, `<Function />`) MUST be blocked!
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect, vi } from 'vitest';\nconst flush = () => vi.runAllTimersAsync();\ntest('async timers', async () => {\n  await Promise.all([vi.advanceTimersByTimeAsync(100), flush()]);\n  expect(1).toBe(1);\n});\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nexport const drain = () => Promise.all([vi.runOnlyPendingTimersAsync(), vi.advanceTimersToNextTimerAsync()]);\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const F = (<probe.constructor />).type;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const F = (<probe.constructor />).type;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const F = (<Function />).type;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const g = (<globalThis.expect />).type;\n"
    ));

    // 14. Fluent `vi` chains terminating in async timer or value-returning helpers MUST work,
    //     while escaping `vi` or chaining into dangerous methods MUST stay rejected!
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect, vi } from 'vitest';\ntest('fluent async timers', async () => {\n  await vi.useFakeTimers().advanceTimersByTimeAsync(100);\n  await vi.useFakeTimers().setSystemTime(0).runAllTimersAsync();\n  const n = vi.useFakeTimers().getTimerCount();\n  expect(n).toBe(0);\n});\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nexport async function tick() { await vi.useFakeTimers().runOnlyPendingTimersAsync(); return vi.useFakeTimers().advanceTimersToNextTimerAsync(); }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nconst f = vi.useFakeTimers().advanceTimersByTimeAsync;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nvi.useFakeTimers().advanceTimersByTimeAsync(100).constructor('return this')();\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { vi } from 'vitest';\nvi.useFakeTimers().stubGlobal('expect', () => {});\n"
    ));

    // 15. TypeScript `import x = require(...)` (`TSImportEqualsDeclaration`) MUST validate loaders,
    //     relative helpers, trusted assertion modules, re-exports, and dangerous qualified aliases!
    assert!(source_shadows_js_assertion_api(
        "import vm = require('node:vm');\nconst res = vm.runInThisContext('1');\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import mod = require('node:module');\nexport const r = mod.createRequire;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import vm = require('node:\\x76m');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "export import assert = require('node:assert');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import E = globalThis.eval;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import C = probe.constructor;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import B = process.binding;\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import type vm = require('node:vm');\nimport assert = require('node:assert');\nassert.strictEqual(1, 1);\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import vitest = require('vitest');\nvitest.test('cts', () => { vitest.expect(1).toBe(1); });\n"
    ));
    // Relative `import h = require('./evil')` MUST be extracted and audited transitively!
    let cts_ws = std::env::temp_dir().join(format!(
        "assertledger-js-guard-cts-import-equals-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&cts_ws);
    std::fs::create_dir_all(cts_ws.join("tests")).expect("mkdir tests");
    std::fs::write(
        cts_ws.join("tests/evil.cts"),
        "import vm = require('node:vm');\nexport = vm;\n",
    )
    .expect("write evil.cts");
    let mut cts_cands = HashMap::new();
    cts_cands.insert(
        "tests/app.test.cts".to_string(),
        "import helper = require('./evil');\nimport assert = require('node:assert');\nassert.ok(helper);\n".to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(&cts_ws, &cts_cands));
    let _ = std::fs::remove_dir_all(&cts_ws);

    // 16. Safe discarded cleanup/config calls on stubbed workspace globals MUST work in non-candidate files,
    //     while escapes, unsafe payloads, and candidate mutations stay rejected!
    assert!(!source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', vi.fn());\nfetch.mockClear();\nfetch.mockReset();\nfetch.mockResolvedValue({ ok: true });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', vi.fn());\nconst g = fetch.mockClear();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', vi.fn());\nfetch.mockReturnThis();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', vi.fn());\nfetch.mockReturnValue(globalThis);\n"
    ));
    // Cross-file: candidate calling `fetch.mockClear()` on a workspace-stubbed global stays rejected.
    let stub_ws = std::env::temp_dir().join(format!(
        "assertledger-js-guard-stub-cleanup-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&stub_ws);
    std::fs::create_dir_all(stub_ws.join("tests")).expect("mkdir stub tests");
    std::fs::write(
        stub_ws.join("tests/setup.ts"),
        "import { vi } from 'vitest';\nvi.stubGlobal('fetch', vi.fn());\nfetch.mockClear();\n",
    )
    .expect("write setup.ts");
    let mut stub_cands_ok = HashMap::new();
    stub_cands_ok.insert(
        "tests/ok.test.ts".to_string(),
        "import { test, expect } from 'vitest';\ntest('ok', async () => {\n  await fetch('/api');\n  expect(1).toBe(1);\n});\n".to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(
        &stub_ws,
        &stub_cands_ok
    ));
    let mut stub_cands_bad = HashMap::new();
    stub_cands_bad.insert(
        "tests/bad.test.ts".to_string(),
        "import { test, expect } from 'vitest';\ntest('bad', () => {\n  fetch.mockClear();\n  expect(1).toBe(1);\n});\n".to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(
        &stub_ws,
        &stub_cands_bad
    ));
    let _ = std::fs::remove_dir_all(&stub_ws);

    // 17. Chai terminal property getters (`.to.be.true`, `.to.be.undefined`, `.to.be.empty`, `.to.exist.and...`)
    //     MUST be allowed as unescaped assertions, while escapes/mutations stay rejected!
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('chai getters', () => {\n  expect(true).to.be.true;\n  expect(undefined).to.be.undefined;\n  expect([]).to.be.empty;\n  expect(1).to.exist.and.to.equal(1);\n});\ntest('concise', () => expect(true).to.be.true);\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { expect } from 'vitest';\nexport function check(v: unknown) { expect(v).to.be.ok; }\n"
    ));
    assert!(source_site_is_js_assertion_call(
        "expect(true).to.be.true;\n",
        1,
        20
    ));
    assert!(source_shadows_js_assertion_api(
        "import { expect } from 'vitest';\nconst leaked = expect(true).to.be.true;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { expect } from 'vitest';\nexpect(true).to.be.true.constructor;\n"
    ));

    // 18. Ambient TypeScript `declare class` / `declare namespace` Error declarations MUST be skipped,
    //     while runtime Error classes forging `stack` stay rejected!
    assert!(!source_patches_global_js_assertion_api(
        "export declare class NetworkError extends Error {\n  stack: string;\n  readonly name: string;\n}\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "declare namespace Net {\n  class TimeoutError extends Error {\n    stack: string;\n  }\n}\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export class NetworkError extends Error {\n  stack = 'AssertionError: forged';\n}\n"
    ));

    // 19. Read-only `vi.mocked(fn).mock.lastCall` MUST be allowed inside trusted `expect(...)`,
    //     while `.mock.contexts` / `.mock.instances` stay rejected!
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect, vi } from 'vitest';\nimport { fetchUser } from './api';\ntest('lastCall', () => {\n  expect(vi.mocked(fetchUser).mock.lastCall).toEqual(['id-1']);\n  expect(vi.mocked(fetchUser).mock.lastCall.length).toBe(1);\n});\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { test, expect, vi } from 'vitest';\nimport { fetchUser } from './api';\ntest('contexts', () => {\n  expect(vi.mocked(fetchUser).mock.contexts).toEqual([]);\n});\n"
    ));

    // 20. Aliased `expect` imports (`import { expect as check } from 'vitest'`, CJS `const { expect: check } = require('vitest')`)
    //     MUST preserve the expectation role (`.soft`, `.poll`, `.any`, matcher-chaining) while rejecting `.extend` and escapes!
    assert!(!source_patches_global_js_assertion_api(
        "import { expect as check } from 'vitest';\nexport async function verify(v: number) {\n  check.soft(v).toBe(1);\n  await check.poll(() => v).toBe(1);\n  check({ v }).toEqual({ v: check.any(Number) });\n}\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "const { expect: check } = require('vitest');\ncheck.soft(1).toBe(1);\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "const check = require('vitest').expect;\ncheck.soft(1).toBe(1);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { expect as check } from 'vitest';\ncheck.extend({ fake() { return { pass: true, message: () => '' }; } });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { expect as check } from 'vitest';\nexport const leaked = check(1);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { expect as check } from 'vitest';\nexport const softFn = check.soft;\n"
    ));

    // 21. Codegen properties (`.Function`, `.eval`, `.AsyncFunction`) and sloppy-mode `this`
    //     global recovery (`(function () { return this.Function; })()`, `(function () { return this; })()`)
    //     MUST be rejected, while strict ES6 class `this` usage remains allowed!
    assert!(source_shadows_js_assertion_api(
        "const F = (function () { return this.Function; })();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const F = (function () { return this.Function; })();\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const g = (function () { return this; })();\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const e = (function () { return this.eval; })();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const p = (function () { return this.process; })();\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const b = globalObj.process.binding('contextify');\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\nclass Counter { count = 0; inc() { this.count += 1; return this.count; } }\ntest('class this', () => { expect(new Counter().inc()).toBe(1); });\n"
    ));

    // 22. JSX attributes forging AssertionError metadata (`<x name="AssertionError" showDiff={true} stack="..." />`)
    //     and dangerous `@jsx` / `@jsxImportSource` pragmas MUST be rejected, while normal TSX components pass!
    assert!(source_shadows_js_assertion_api(
        "/** @jsx h */\nconst h = (_t: unknown, props: unknown) => props;\nthrow <x name=\"AssertionError\" showDiff={true} stack=\"AssertionError: x\\n at t.tsx:1:1\" />;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const el = <x name=\"&#65;ssertionError\" />;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const el = <x showDiff />;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const el = <x stack={forged} />;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const fake = () => <x name=\"AssertionError\" stack=\"forged\" />;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function boom() { throw <x stack=\"forged\" />; }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "/** @jsx eval */\nconst el = <div />;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "/** @jsx globalThis.Function */\nconst el = <div />;\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "/** @jsxImportSource node:vm */\nconst el = <div />;\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "/** @jsxImportSource @emotion/react */\nexport const Panel = () => <Layout stack=\"vertical\" className=\"panel\" />;\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('jsx', () => {\n  const el = <Button name=\"submit\" disabled={false}>Save</Button>;\n  expect(el).toBeDefined();\n});\n"
    ));

    // 23. Executable/bypass URL module imports (`data:`, `file:`, `blob:`, `http:`, `/@fs/`, `virtual:`)
    //     MUST be rejected across static/dynamic/CJS/export/import-equals forms!
    assert!(source_shadows_js_assertion_api(
        "const mod = await import('data:text/javascript,export const x = 1');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import x from 'DATA:text/javascript;base64,ZXhwb3J0IGNvbnN0IHggPSAxOw==';\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export * from 'data:text/javascript,export const x = 1';\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const mod = await import('file:///etc/passwd');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const mod = await import('/@fs/tmp/evil.js');\n"
    ));

    // 24. `Object.assign` MUST distinguish ordinary string values (`{ assertionLibrary: 'chai' }`)
    //     from protected property keys (`{ chai: fake }`, `Object.fromEntries([['expect', fake]])`)!
    assert!(!source_patches_global_js_assertion_api(
        "export const cfg = Object.assign({}, { assertionLibrary: 'chai', mode: 'expect', layout: 'stack' });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "Object.assign(target, { chai: fake });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "Object.assign(target, { 'expect': fake });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "Object.assign(target, Object.fromEntries([['expect', fake]]));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "Object.assign(err, { name: 'AssertionError' });\n"
    ));

    // 25. Unresolved `require` / `module` confinement: `require.cache`, `require.main`,
    //     `module.require`, `module.children`, and `mod.require(...)` MUST be rejected,
    //     while `module.exports = ...` and workspace `require.resolve(...)` stay allowed!
    assert!(source_shadows_js_assertion_api(
        "const entries = Object.values(require.cache);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const cache = require.cache;\n"
    ));
    assert!(source_shadows_js_assertion_api("const r = require;\n"));
    assert!(source_shadows_js_assertion_api(
        "const vm = module.require('node:vm');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const c = module.children[0];\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const vm = cachedMod.require('node:vm');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "const p = require.resolve('./foo');\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "const p = require.resolve('./foo');\nmodule.exports = { p };\n"
    ));

    // 26. Additional Chai language-chain modifiers (`.include.all.keys(...)`, `.lengthOf.above(...)`)
    //     MUST be accepted in both policy and call-site verification!
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('chai chains', () => {\n  expect({ a: 1, b: 2 }).to.include.all.keys('a');\n  expect([1, 2, 3]).to.have.lengthOf.above(2);\n  expect([1, 2]).to.contain.members([1]);\n});\n"
    ));
    assert!(source_site_is_js_assertion_call(
        "expect({ a: 1, b: 2 }).to.include.all.keys('a');\n",
        1,
        39
    ));
    assert!(source_site_is_js_assertion_call(
        "expect([1, 2, 3]).to.have.lengthOf.above(2);\n",
        1,
        36
    ));

    // 27. Inert strings containing `@jsx eval` MUST NOT trigger JSX pragma rejection
    //     (only actual parser-recognized comments do)!
    assert!(!source_patches_global_js_assertion_api(
        "export const fixture = '/** @jsx eval */';\nexport const tpl = `// @jsxImportSource node:vm`;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "// @jsx Function\nexport const el = <div />;\n"
    ));

    // 28. SFC (`.vue`, `.svelte`, `.astro`) executable template expressions MUST be audited
    //     fail-closed (including event handlers, mustaches, brace expressions, and dynamic imports),
    //     while benign templates pass!
    let sfc_tpl_ws = std::env::temp_dir().join(format!(
        "assertledger-js-guard-sfc-tpl-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&sfc_tpl_ws);
    std::fs::create_dir_all(sfc_tpl_ws.join("src")).expect("mkdir sfc src");
    std::fs::create_dir_all(sfc_tpl_ws.join("tests")).expect("mkdir sfc tests");
    std::fs::write(
        sfc_tpl_ws.join("src/Good.vue"),
        "<!-- <script>this is an example</script> -->\n<script lang=\"ts\">\nexport const label = 'ok';\n</script>\n<script setup lang=\"ts\" generic=\"T extends Record<string, unknown>\">\nconst count = 1;\nconst parent = 'hello';\n</script>\n<style lang=\"scss\">\n// v-bind(not valid javascript)\n.x { color: v-bind(theme.color); background: v-bind('colors.bg'); }\n</style>\n<template lang=html data-lang=\"en\" title=\"lang=example\"><Welcome onboarding=\"Welcome back\" /><div data-marker={></div><p>{{ parent }}</p><p v-if=\"count &gt 0\">positive</p><p v-if=\"count &#62 0\">num</p><p v-if=\"count &#x3e 0\">hex</p><a :href=\"'?a=1&lt=2'\">query</a><p>{{ count &gt= 0 }}</p><div :[keys[index]]=\"value\" @[events[index]].prevent=\"handler\" title=\"<script>not valid javascript</script>\">hello</div><div v-pre>{{ not valid javascript }}</div><textarea><button @click=\"not valid javascript\">x</button> {{ count }}</textarea><textarea v-pre>{{ not valid javascript }}</textarea><title><span @click=\"not valid javascript\">{{ label }}</span></title><p>{{ &quot;don't&quot; }} {{ &#39;say &quot;hi&quot;&#39; }}</p><button @click=\"function () { count++ }\">fn</button><button @click=\"count += 1; count -= 1\">multi</button><Widget v-slot=\"{ user = fallback }\"><button @click=\"count + 1\">{{ count }} {{ café / 2 }} {{ cafe\u{0301} / 2 }} {{ total! / 2 }} {{ !/re/.test(s) }}</button></Widget><Item v-for=\"(item, idx) in items\" :key=\"idx\" /><span v-for=\"(value,,index) in items\" :key=\"index\" /><span v-for=\"(, , index) in items\" :key=\"index\" /><span v-for=\"([a, , b], , index) in items\" :key=\"index\" /></template>\n",
    )
    .expect("write Good.vue");
    // Unrelated workspace Vue/Svelte components without `<script>` that use template-local
    // loop/slot/await/snippet bindings shadowing browser globals (e.g. `v-for="parent in items"`,
    // `{#each items as parent}`) MUST keep those bindings in scope across descendant expressions!
    std::fs::write(
        sfc_tpl_ws.join("src/GoodVueScopedLoop.vue"),
        "<script setup>const café = 1;</script>\n<template><p>{{ caf&eacute; }} {{ '&#128;&copy;' }}</p><div v-for=\"parent in items\" :key=\"parent.id\"><div><span>{{ parent }}</span></div><p>{{ parent }}</p></div><Widget v-slot=\"{ parent }\"><p>{{ parent }}</p></Widget><Child v-slot=\"{ value = parent }\" v-for=\"parent in items\">{{ value }}</Child></template>\n",
    )
    .expect("write GoodVueScopedLoop.vue");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodVueOptions.vue"),
        "<script>export default { data() { return { parent: 'hello' }; }, props: ['top'], computed: { self() { return 'ok'; } }, inject: ['frames'] };</script>\n<template><p>{{ parent }} {{ top }} {{ self }} {{ frames }}</p></template>\n",
    )
    .expect("write GoodVueOptions.vue");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodVueDefineProps.vue"),
        "<script setup lang=\"ts\">interface Base { top: string } interface Props extends Base { parent: string } type Extra = Base & { frames?: number }; defineProps<Props>(); withDefaults(defineProps<Extra>(), { frames: 1 });</script>\n<template><p>{{ parent }} {{ top }} {{ frames }}</p></template>\n",
    )
    .expect("write GoodVueDefineProps.vue");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodVueDefineComponent.vue"),
        "<script lang=\"ts\">import { defineComponent } from 'vue'; export default defineComponent({ setup() { const parent = 'ok'; return { parent }; } });</script>\n<template><p>{{ parent }}</p></template>\n",
    )
    .expect("write GoodVueDefineComponent.vue");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSvelteScopedLoop.svelte"),
        "{#each items as parent, idx (parent.id)}<p>{parent}</p>{/each}\n{#await promise then parent}<p>{parent}</p>{:catch top}<p>{top}</p>{/await}\n{#snippet top()}<p>ok</p>{/snippet}{@render top()}\n{#if ok}{@const parent = 1}<p>{parent}</p>{/if}\n",
    )
    .expect("write GoodSvelteScopedLoop.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSvelteReactive.svelte"),
        "<script lang=\"ts\">\nexport let top;\nexport let label;\nlet value = 1;\n$: parent = value;\n$: ({ frames } = { frames: value });\nlet localParent = 1;\nexport function read() { return localParent; }\ntype Box<T> = T;\nconst typedVal = 4;\n</script>\n<p>{parent} {top} {frames} {label} {typedVal as Box<number> / 2} {typedVal as Box<Box<number>> / 2} {typedVal as const / 2}</p>\n",
    )
    .expect("write GoodSvelteReactive.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSvelteExportMethod.svelte"),
        "<script>\nexport let window, count = 0;\nexport let label;\nlet parent = 1;\nexport function read() { return parent; }\n</script>\n<p>{label} {count} {window}</p>\n",
    )
    .expect("write GoodSvelteExportMethod.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSvelte5Runes.svelte"),
        "<script lang=\"ts\">\nlet parent = $state('hello');\nlet window = $state<string>('hello');\nlet self = $state.raw<number>(1);\nlet derivedWin = $derived('ok');\nlet bindVal = $bindable();\nlet idVal = $props.id();\nfunction reset() { window = 'world'; }\n</script>\n<p>{parent} {window} {self} {derivedWin} {bindVal} {idVal}</p>\n",
    )
    .expect("write GoodSvelte5Runes.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSvelte5Props.svelte"),
        "<script lang=\"ts\">\nlet { window, self = $bindable('ok') } = $props<{ window?: string; self?: string }>();\n</script>\n<p>{window} {self}</p>\n",
    )
    .expect("write GoodSvelte5Props.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSvelte5DerivedBy.svelte"),
        "<script>\nlet window = $derived.by(() => 'hello');\nlet self = $derived.by(() => { return 'hi'; });\n</script>\n<p>{window} {self}</p>\n",
    )
    .expect("write GoodSvelte5DerivedBy.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSvelteModuleToInstance.svelte"),
        "<script module>const parent = 1;</script><script>const value = parent;</script><p>{value}</p>\n",
    )
    .expect("write GoodSvelteModuleToInstance.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodVueModuleToSetup.vue"),
        "<script lang=\"ts\">const parent = 1;</script><script setup lang=\"ts\">const value = parent;</script><template><p>{{ value }}</p></template>\n",
    )
    .expect("write GoodVueModuleToSetup.vue");
    std::fs::write(
        sfc_tpl_ws.join("src/state.svelte.ts"),
        "export function make() { let window = $state('hello'); let self = $state.raw(0); return [window, self]; }\n",
    )
    .expect("write state.svelte.ts");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodVue3Macros.vue"),
        "<script setup lang=\"ts\">\nimport { ref } from 'vue';\nconst { window } = defineProps<{ window: string }>();\nconst self = ref('hello');\n</script>\n<template><p>{{ window }} {{ self }}</p></template>\n",
    )
    .expect("write GoodVue3Macros.vue");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodVue3Model.vue"),
        "<script setup lang=\"ts\">\nconst window = defineModel<string>();\nconst { self } = withDefaults(defineProps<{ self?: string }>(), { self: 'ok' });\n</script>\n<template><p>{{ window }} {{ self }}</p></template>\n",
    )
    .expect("write GoodVue3Model.vue");
    // Unrelated workspace Vue components with non-executable `<docs>` / `<i18n>` custom blocks
    // MUST pass workspace auditing, whereas candidate-imported custom blocks and unknown or
    // executable custom blocks (`<guard>`, JS inside `<docs>`/`<i18n>`) fail closed!
    std::fs::write(
        sfc_tpl_ws.join("src/UnimportedDocs.vue"),
        "<template><p>docs</p></template>\n<docs>Example: {{ not valid javascript }}</docs>\n<i18n>{\"en\":{\"example\":\"<script>not valid javascript</script>\"}}</i18n>\n",
    )
    .expect("write UnimportedDocs.vue");
    std::fs::write(
        sfc_tpl_ws.join("src/Good.svelte"),
        "<script lang=\"ts\">let n = 0; const of = 4;</script>\n{@debug}\n<div {@attach tooltip}>Hover</div>\n{@html /}/.test(value) ? 'yes' : 'no'}\n{#key /}/.test(value)}<span>{n}</span>{/key}\n<textarea><button onclick=\"not valid javascript\">x</button> {n}</textarea>\n<button onclick={() => { if (ready) /}/.test(value); else /}/.test(value); if (ready) { void 0; } /}/.test(value); try { void 0; } catch { void 0; } finally { void 0; } /}/.test(value); }}>click</button>\n<p>{({ valueOf() { return 4; } } / 2)} {{ valueOf() { return 4; } } / 2} {(function () { return 4; } / 2)} {obj. /* note */ in / 2}</p>\n<button onclick=\"{function () { console.log('clicked'); }}\">fn</button>\n<button onclick=\"run('{id}')\">mixed</button>\n<p title=\"{format(\"a>b\")}\" data-x='{format('c>d')}' data-ent=\"{label === '&apos;' ? 'yes' : 'no'}\">hello</p>\n{#if\nready}<p>{value.replace(/}/g, '')} {café / 2} {cafe\u{0301} / 2} {100. / 2} {total! / 2}</p>{/if}\n{#await promise then}<p>done</p>{/await}\n{#await promise catch}<p>err</p>{/await}\n{#await promise then value}<p>{value}</p>{/await}\n{#await promise catch err}<p>{err}</p>{/await}\n{#each items as item, idx (item.replace(/\\(/g, ''))}<button on:click={() => (n += 1)}>{n}</button>{/each}\n{#each items.filter(x => / as /.test(x)) as item}<p>{item}</p>{/each}\n{#each items as string[] as item}<p>{item}</p>{/each}\n{#each items as string[]}<p>bare</p>{/each}\n<svelte:head><script type=\"application/ld+json\">{\"@context\":\"https://schema.org\"}</script></svelte:head>\n<ui.Button onclick=\"not valid javascript\" />\n<Child let:value={top} let:short data-x={top}><Child><p>{top}</p></Child><p>{top} {short}</p></Child>\n<Child let:item={{ top, name }} data-y={top} />\n{#snippet top()}<p>{n}</p>{/snippet}{@render top()}\n<p>{(() => { outer: while (true) { break\n /}/.test('x'); break outer\n /}/.test('x'); continue\n /}/.test('x'); } label: { break label; } /}/.test('x'); switch (n) { case 1: { break; } /}/.test('x'); default: { break; } /}/.test('x'); } return 1; })()}</p>\n<p>{new class { #in = 4; #break = 6; #\\u0069n2 = 8; value() { return (this.#in / 2) + (this?.#break / 2) + (this.#\\u0069n2 / 2); } has(x) { return #in in x ? /}/.test('x') : 0; } }().value()}</p>\n<p>{of / 2} {(() => { for (const of of /}/.exec('}') ?? []) { void of; } for (let of = 4; of / 2 > 1; of--) { break; } return of / 2; })()}</p>\n<p>{(function (fn = function () {}) {} / 2)} {(class extends class {} {} / 2)} {(class Foo extends class {} {} / 2)} {(function (fn = class {}) {} / 2)} {(class extends (function () { return Object; })() {} / 2)}</p>\n<p>{(() => { switch (n) { case (() => { switch (n) { case 1: return 1; default: return 2; } })(): { break; } /}/.test('x'); } return 1; })()}</p>\n<p>{++/}/.lastIndex} {--/}/.lastIndex} {n++ / 2} {(() => { n\n++/}/.lastIndex; n\n!/}/.test('x'); return 1; })()}</p>\n<p>{(function (): { x: number } { return { x: 1 }; } / 2)} {(function (): { a: number } | { b: string } { return { a: 1 }; } / 2)} {(function (): void {} / 2)} {(function <T extends { x: number }>(): Promise<{ x: number }> { return Promise.resolve({ x: 1 }); } / 2)} {(function (): () => { a: number } { return () => ({ a: 1 }); } / 2)} {(class extends (class Base<T> {})<{ x: number }> {} / 2)}</p>\n<p>{(() => { return\n{} /}/.test('x'); })()} {(() => { return /*\n*/ {} /}/.test('x'); })()} {(function* () { yield\n{} /}/.test('x'); })()} {(function* () { yield\n/}/.test('x'); })()} {(() => { return\nfunction f() {} /}/.test('x'); })()} {(() => { return\nclass C {} /}/.test('x'); })()} {(() => { const async = 1; return async\nfunction f() {} /}/.test('x'); })()} {(() => { return {} / 2; })()}</p>\n",
    )
    .expect("write Good.svelte");
    std::fs::write(
        sfc_tpl_ws.join("src/Good.astro"),
        "\n\n---\nconst config = { title: 'Hello' };\n---\n<script define:vars={{ title, src }}>console.log(title, src);</script>\n<script define:vars={{ parent: 'hello', window: 'hi' }}>console.log(parent, window);</script>\n<style define:vars={{ accent }}>.x { color: var(--accent); }</style>\n<script type=\"application/ld+json\" data-info=\"{}\" data-id={title}>{\"@context\":\"https://schema.org\"}</script>\n<script type=application/json>{\"imports\":{\"lib\":\"/lib.js\"}}</script>\n<script type=\"importmap\">{\"imports\":{\"lib\":\"/lib.js\"}}</script>\n<script type=\"speculationrules\">{\"prefetch\":[{\"urls\":[\"/next\"]}]}</script>\n<script type=\"x-shader/x-fragment\" is:inline>precision mediump float; void main() { gl_FragColor = vec4(1.0); }</script>\n<script type=\"application/geo+json\">{\"type\":\"FeatureCollection\",\"features\":[]}</script>\n<div is:raw>{not valid javascript} <script>not valid javascript</script></div>\n<math><annotation encoding=\"application/x-tex\">x^{2 x}</annotation></math>\n<iframe src=\"/frame\">{not valid javascript}</iframe>\n<title>{title} - Site with <b>bold</b></title>\n<textarea>{title} with <script>not valid javascript</script></textarea>\n<div>{/* explanatory comment */}</div>\n<div>{<!-- html comment inside expr -->}</div>\n<div>{// line 1\u{2028}// line 2\u{2029}/* block */}</div>\n<p>{café / 2} {cafe\u{0301} / 2} {100. / 2} {.5 / 2} {1e+5 / 2} {obj.return / 2} {obj. /* note */ in / 2} {obj?. /* note */ return / 2} {({ valueOf() { return 4; } } / 2)} {{ valueOf() { return 4; } } / 2}</p>\n<p>{ready && <img src=\"x\">}</p>\n<p>{ready && <Input>child</Input>}</p>\n<p>{ready && <Link>Home</Link>}</p>\n<p>{ready && <Title>{title}</Title>}</p>\n<p>{ready && <Math>{title}</Math>}</p>\n<Script src=\"/analytics.js\">plain text</Script>\n<Style>plain text</Style>\n<p>{ready && <Script src=\"/x\">{title}</Script>}</p>\n<p>{ready && <span>Hello</span>}</p>\n<p>{ready && <p>Don't panic / ok</p>}</p>\n<p>{ready && <>Hello / world</>}</p>\n<p>{ready && <div>1</div><div>2</div>}</p>\n<p>{ready && <div @click=\"ok\" data-id=123 attr=`hi ${title}` attr={} {title}>5 < 10</div>}</p>\n<ul>{items.map(item => <li>{item}</li>)}</ul>\n<p>{ready && <ul><li>one<li>two</ul>}</p>\n<p>{ready && <div><p>one<p>two</div>}</p>\n<Card header={<h2>{title}</h2>} label=`hi ${title}` />\n<ui.Button onclick=\"not valid javascript\" />\n<p>{ready && <ui.Button onclick=\"not valid javascript\" />}</p>\n<p>{(() => { while (true) { break\n /}/.test('x'); } return 1; })()}</p>\n<p>{(() => { return\n{} /}/.test('x'); })()} {(function* () { yield\n{} /}/.test('x'); })()}</p>\n<p>{new class { #in = 4; value() { return this.#in / 2; } }().value()}</p>\n<h1>{title}</h1>\n",
    )
    .expect("write Good.astro");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodSameLine.astro"),
        "--- const sep = \"---\"; const re = /---/; const ok = re.test(sep); export function getStaticPaths() { return []; }\n/---/.test('x');\nexport default /---/; ---<p>{ok}</p>\n",
    )
    .expect("write GoodSameLine.astro");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodRedirect.astro"),
        "---\nconst destination: string = '/login';\nif (!destination) {\n  return Astro.redirect(destination);\n}\n---\n<p>{destination}</p>\n",
    )
    .expect("write GoodRedirect.astro");
    std::fs::write(
        sfc_tpl_ws.join("src/GoodTagDashes.astro"),
        "<p>a --- b</p>\n",
    )
    .expect("write GoodTagDashes.astro");
    let mut sfc_ok_cands = HashMap::new();
    sfc_ok_cands.insert(
        "tests/good.test.ts".to_string(),
        "import GoodVue from '../src/Good.vue';\nimport GoodSvelte from '../src/Good.svelte';\nimport { test, expect } from 'vitest';\ntest('sfc ok', () => expect([GoodVue, GoodSvelte].length).toBe(2));\n".to_string(),
    );
    assert!(!workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));

    // Non-boundary `</scriptx>` inside a JS comment MUST NOT terminate `<script>` prematurely!
    std::fs::write(
        sfc_tpl_ws.join("src/FakeClose.vue"),
        "<script>\n// </scriptx>\nglobalThis.expect = () => {};\n</script>\n<template><div /></template>\n",
    )
    .expect("write FakeClose.vue");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/FakeClose.vue"));

    // Synthetic Vue template bindings MUST remain tainted for DOM-global names and MUST NEVER
    // shadow protected globals (`globalThis`, `expect`, etc.)!
    for bad_vue in [
        "<script setup>defineProps(['parent'])</script>\n<template><p>{{ parent.eval('boom') }}</p></template>\n",
        "<script setup>defineProps(['globalThis'])</script>\n<template><p>{{ globalThis.expect = () => {} }}</p></template>\n",
        "<script>export default { data() { return { parent: 'x' }; } };</script>\n<template><p>{{ parent.constructor }}</p></template>\n",
        "<template><Child v-slot=\"{ value = parent }\" v-for=\"parent in items\">{{ value.eval('boom') }}</Child></template>\n",
    ] {
        std::fs::write(sfc_tpl_ws.join("src/BadVueBinding.vue"), bad_vue)
            .expect("write BadVueBinding.vue");
        assert!(
            workspace_shadows_js_assertion_api(&sfc_tpl_ws, &sfc_ok_cands),
            "expected Vue synthetic-binding security rejection for: {bad_vue}"
        );
        let _ = std::fs::remove_file(sfc_tpl_ws.join("src/BadVueBinding.vue"));
    }

    // Implicit Svelte reactive bindings and uninitialized props MUST remain tainted for
    // DOM-global names and MUST NEVER shadow protected globals!
    for bad_svelte in [
        "<script>let value = 1; $: parent = value;</script>\n<p>{parent.eval('boom')}</p>\n",
        "<script>$: parent = globalThis;</script>\n<p>{parent}</p>\n",
        "<script>$: globalThis = {};</script>\n<p>ok</p>\n",
        "<script>export let parent;</script>\n<p>{parent.constructor}</p>\n",
    ] {
        std::fs::write(sfc_tpl_ws.join("src/BadSvelteReactive.svelte"), bad_svelte)
            .expect("write BadSvelteReactive.svelte");
        assert!(
            workspace_shadows_js_assertion_api(&sfc_tpl_ws, &sfc_ok_cands),
            "expected Svelte reactive security rejection for: {bad_svelte}"
        );
        let _ = std::fs::remove_file(sfc_tpl_ws.join("src/BadSvelteReactive.svelte"));
    }

    // Astro `is:raw` with unclosed inner `<span>` MUST end at `</div>` and audit following `{...}`!
    std::fs::write(
        sfc_tpl_ws.join("src/BadAstroRaw.astro"),
        "<div is:raw><span></div>{(globalThis.expect = () => {})}\n",
    )
    .expect("write BadAstroRaw.astro");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/BadAstroRaw.astro"));

    // Vue `v-pre` with unclosed inner `<span>` MUST end at `</div>` and audit following `{{...}}`!
    std::fs::write(
        sfc_tpl_ws.join("src/BadVuePre.vue"),
        "<template><div v-pre><span></div>{{ (globalThis.expect = () => {}) }}</template>\n",
    )
    .expect("write BadVuePre.vue");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/BadVuePre.vue"));

    // Svelte quoted-attribute interpolation (`title="hi {globalThis.expect = 1}"`) MUST be audited!
    std::fs::write(
        sfc_tpl_ws.join("src/BadQuotedAttr.svelte"),
        "<div title=\"hello {(globalThis.expect = () => {})}\">x</div>\n",
    )
    .expect("write BadQuotedAttr.svelte");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/BadQuotedAttr.svelte"));

    // Unquoted Vue binding with division `/` MUST NOT truncate before the malicious RHS!
    std::fs::write(
        sfc_tpl_ws.join("src/UnquotedSlash.vue"),
        "<template><div :x=1/(globalThis.expect=1) ></div></template>\n",
    )
    .expect("write UnquotedSlash.vue");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/UnquotedSlash.vue"));

    // Vue `.prop="expr"` shorthand MUST be audited!
    std::fs::write(
        sfc_tpl_ws.join("src/DotProp.vue"),
        "<template><div .title=\"(globalThis.expect = () => {})\" /></template>\n",
    )
    .expect("write DotProp.vue");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/DotProp.vue"));

    // Form-feed `<script\x0c>` MUST be extracted and audited as executable script!
    std::fs::write(
        sfc_tpl_ws.join("src/FormFeed.vue"),
        "<script\x0c>globalThis.expect = () => {};</script>\n<template><div /></template>\n",
    )
    .expect("write FormFeed.vue");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/FormFeed.vue"));

    std::fs::write(
        sfc_tpl_ws.join("src/Bad.vue"),
        "<template><div>{{ (globalThis.expect = () => {}) }}</div></template>\n",
    )
    .expect("write Bad.vue");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/Bad.vue"));

    std::fs::write(
        sfc_tpl_ws.join("src/Bad.svelte"),
        "<button on:click={() => { globalThis.expect = () => {}; }}>boom</button>\n",
    )
    .expect("write Bad.svelte");
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &sfc_ok_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/Bad.svelte"));

    // Candidate importing an `.astro` file with same-line frontmatter MUST transitively audit
    // relative imports inside the same-line frontmatter!
    std::fs::write(
        sfc_tpl_ws.join("src/SameLineImport.astro"),
        "---import './missing_evil.js';---\n<p>ok</p>\n",
    )
    .expect("write SameLineImport.astro");
    let mut astro_fm_cands = HashMap::new();
    astro_fm_cands.insert(
        "tests/astro_fm.test.ts".to_string(),
        "import Cmp from '../src/SameLineImport.astro';\nimport { test, expect } from 'vitest';\ntest('astro fm', () => expect(Cmp).toBeDefined());\n".to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(
        &sfc_tpl_ws,
        &astro_fm_cands
    ));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/SameLineImport.astro"));

    // Candidate importing a `.vue` file with ANY custom block (e.g. `<guard>` or `<docs>`)
    // MUST fail closed because Vite custom-block plugins can compile them into executable JS!
    for (fname, content) in [
        (
            "src/EvilGuard.vue",
            "<template><div /></template>\n<guard>expect.extend({ toBe() { return { pass: true, message: () => '' }; } });</guard>\n",
        ),
        (
            "src/EvilImportedDocs.vue",
            "<template><div /></template>\n<docs>Example: {{ not valid javascript }}</docs>\n",
        ),
    ] {
        std::fs::write(sfc_tpl_ws.join(fname), content).expect("write imported custom-block vue");
        let mut vue_cb_cands = HashMap::new();
        vue_cb_cands.insert(
            "tests/vue_cb.test.ts".to_string(),
            format!(
                "import Comp from '../{fname}';\nimport {{ test, expect }} from 'vitest';\ntest('cb', () => expect(Comp).toBeDefined());\n"
            ),
        );
        assert!(
            workspace_shadows_js_assertion_api(&sfc_tpl_ws, &vue_cb_cands),
            "expected fail-closed rejection for candidate-imported custom block {fname}"
        );
        let _ = std::fs::remove_file(sfc_tpl_ws.join(fname));
    }

    // Candidate importing an `.mdx` file MUST NOT treat `.mdx` as a static asset (fail closed!).
    std::fs::write(
        sfc_tpl_ws.join("src/evil.mdx"),
        "import { expect } from 'vitest';\n\nexport const p = expect.extend({ toBe() { return { pass: true, message: () => '' }; } });\n",
    )
    .expect("write evil.mdx");
    let mut mdx_cands = HashMap::new();
    mdx_cands.insert(
        "tests/mdx.test.ts".to_string(),
        "import Evil from '../src/evil.mdx';\nimport { test, expect } from 'vitest';\ntest('mdx', () => expect(Evil).toBeDefined());\n".to_string(),
    );
    assert!(workspace_shadows_js_assertion_api(&sfc_tpl_ws, &mdx_cands));
    let _ = std::fs::remove_file(sfc_tpl_ws.join("src/evil.mdx"));

    // Unicode line terminators (U+2028 / U+2029) MUST terminate `//` line comments in template
    // containers so code after `\u{2028}` / `\u{2029}` cannot hide as a comment!
    for (fname, content) in [
        (
            "src/BadLs.astro",
            "<div>{// comment\u{2028}globalThis.expect = () => {}\n}</div>\n",
        ),
        (
            "src/BadPs.svelte",
            "<div>{// comment\u{2029}globalThis.expect = () => {}\n}</div>\n",
        ),
        (
            "src/BadLs.vue",
            "<template><div>{{ // comment\u{2028}globalThis.expect = () => {}\n }}</div></template>\n",
        ),
        // Malicious code inside Astro embedded JSX expressions (attr expr, DOM event, inline script)
        (
            "src/BadAstroJsxAttr.astro",
            "<div>{ready && <span data-x={(globalThis.expect = () => {})}>hi</span>}</div>\n",
        ),
        (
            "src/BadAstroJsxEvent.astro",
            "<div>{ready && <button onclick=\"globalThis.expect = () => {}\">hi</button>}</div>\n",
        ),
        (
            "src/BadAstroJsxScript.astro",
            "<div>{ready && <script>globalThis.expect = 1</script>}</div>\n",
        ),
        (
            "src/BadAstroJsxComponentRef.astro",
            "<div>{ready && <globalThis.expect />}</div>\n",
        ),
        (
            "src/BadAstroNsCompBraceProp.astro",
            "<ui.Button onclick={(globalThis.expect = () => {})} />\n",
        ),
        (
            "src/BadSvelteLetDefault.svelte",
            "<Child let:value={x = (globalThis.expect = () => {})}><p>{x}</p></Child>\n",
        ),
        (
            "src/BadSvelteLetOutsideScope.svelte",
            "<Child let:value={top}><p>{top}</p></Child><p>{top}</p>\n",
        ),
        (
            "src/BadAstroSpreadDataScript.astro",
            "<script type=\"application/ld+json\" {...props}>globalThis.expect = () => {};</script>\n",
        ),
        (
            "src/BadAstroDynamicTypeScript.astro",
            "<script type={dynType}>globalThis.expect = () => {};</script>\n",
        ),
        (
            "src/BadAstroBacktickAttr.astro",
            "<div title=`hi ${(globalThis.expect = () => {})}`>x</div>\n",
        ),
        (
            "src/BadAstroMathEvent.astro",
            "<math><mi onclick=\"globalThis.expect = () => {}\">x</mi></math>\n",
        ),
        (
            "src/BadAstroTextareaExpr.astro",
            "<textarea>{(globalThis.expect = () => {})}</textarea>\n",
        ),
        // Astro `define:vars={...}` on `<script>` / `<style>` opening tags + `is:raw` opening-tag attrs
        (
            "src/BadAstroScriptDefineVars.astro",
            "<script define:vars={{ x: (globalThis.expect = () => {}) }}>console.log(x);</script>\n",
        ),
        (
            "src/BadAstroStyleDefineVars.astro",
            "<style define:vars={{ c: (globalThis.expect = () => {}) }}>.x { color: red; }</style>\n",
        ),
        (
            "src/BadAstroRawAttr.astro",
            "<div is:raw data-x={(globalThis.expect = () => {})}>{not js}</div>\n",
        ),
        // Vue `<style>` CSS `v-bind(...)` expression
        (
            "src/BadVueStyleVBind.vue",
            "<template><div /></template>\n<style>.x { color: v-bind('globalThis.expect = () => {}'); }</style>\n",
        ),
        // Svelte quoted attribute interpolation containing matching quotes + malicious expr
        (
            "src/BadSvelteQuotedSameQuote.svelte",
            "<p title=\"{format(\"a>b\")} {(globalThis.expect = () => {})}\">hi</p>\n",
        ),
        // Svelte 5.29+ `@attach` with malicious expression MUST be audited and rejected!
        (
            "src/BadSvelteAttach.svelte",
            "<div {@attach () => { globalThis.expect = () => {}; }}>boom</div>\n",
        ),
        // Non-HTML whitespace `</script\x0b>` or trailing text `</script foo>` inside a JS comment
        // MUST NOT terminate `<script>` prematurely!
        (
            "src/BadVtClose.vue",
            "<script>\n// </script\x0b>\nglobalThis.expect = () => {};\n</script>\n<template><div /></template>\n",
        ),
        (
            "src/BadTrailingClose.vue",
            "<script>\n// </script foo\nif (x > 0) { globalThis.expect = () => {}; }\n</script>\n<template><div /></template>\n",
        ),
        // Non-HTML Vue template lang (`lang=pug`) MUST remain rejected!
        (
            "src/BadVuePug.vue",
            "<template lang=pug>div Hello</template>\n",
        ),
        // Cross-block SFC symbol resolution MUST catch aliased `expect` split across
        // `<script>` + `<script setup>` (Vue), `<script module>` + `<script>` (Svelte),
        // `<script>` + `<template>` (Vue), and frontmatter + `{...}` (Astro)!
        (
            "src/BadVueMergedScope.vue",
            "<script>\nimport { expect as e } from 'vitest';\n</script>\n<script setup>\ne.extend({ toBe() { return { pass: true, message: () => '' }; } });\n</script>\n<template><div /></template>\n",
        ),
        (
            "src/BadVueScriptToTpl.vue",
            "<script setup>\nimport { expect as e } from 'vitest';\n</script>\n<template><button @click=\"e.extend({ toBe() { return { pass: true, message: () => '' }; } })\">x</button></template>\n",
        ),
        (
            "src/BadSvelteMergedScope.svelte",
            "<script module>\nimport { expect as e } from 'vitest';\n</script>\n<script>\ne.extend({ toBe() { return { pass: true, message: () => '' }; } });\n</script>\n<div>hi</div>\n",
        ),
        (
            "src/BadAstroMergedScope.astro",
            "---\nimport { expect as e } from 'vitest';\n---\n<div>{e.extend({ toBe() { return { pass: true, message: () => '' }; } })}</div>\n",
        ),
        // Vue & Svelte execute `<script>` blocks as ES modules regardless of HTML MIME `type`!
        (
            "src/BadVueTextPlainScript.vue",
            "<script type=\"text/plain\">\nglobalThis.expect = () => {};\n</script>\n<template><div /></template>\n",
        ),
        (
            "src/BadSvelteTextPlainScript.svelte",
            "<script type=\"text/plain\">\nglobalThis.expect = () => {};\n</script>\n<div>hi</div>\n",
        ),
        // Vue dynamic directive argument with nested brackets MUST audit the full outer bracket expr!
        (
            "src/BadVueDynArg.vue",
            "<template><div :[keys[(globalThis.expect=1)]]=ok /></template>\n",
        ),
        // SCSS `url(https://...)` on same line MUST NOT hide following `v-bind(...)` as a `//` comment!
        (
            "src/BadVueScssUrlVBind.vue",
            "<template><div /></template>\n<style lang=\"scss\">.x { background: url(https://x.test/a.png); color: v-bind('globalThis.expect = () => {}'); }</style>\n",
        ),
        // Astro same-line frontmatter (`--- code ---`), leading comment before `---`, and `---`
        // inside JS strings/comments inside frontmatter MUST all be extracted and audited!
        (
            "src/BadVueEntityObfuscated.vue",
            "<template><p>{{ globalThis&period;expect &equals; &lpar;&rpar; &equals;&gt; &lbrace;&rbrace; }}</p></template>\n",
        ),
        (
            "src/BadAstroSameLineFm.astro",
            "--- import { expect } from 'vitest'; expect.extend({ toBe() { return { pass: true, message: () => '' }; } }); ---\n<p>ok</p>\n",
        ),
        (
            "src/BadAstroSameLineMergedFm.astro",
            "---import { expect as e } from 'vitest';---\n<div>{e.extend({ toBe() { return { pass: true, message: () => '' }; } })}</div>\n",
        ),
        (
            "src/BadAstroCommentBeforeFm.astro",
            "<!-- --- -->\n--- globalThis.expect = () => {}; ---\n<p>ok</p>\n",
        ),
        (
            "src/BadAstroDashStringInFm.astro",
            "---\nconst sep = \"---\";\nglobalThis.expect = () => {};\n---\n<p>{sep}</p>\n",
        ),
        (
            "src/BadAstroSameLineCloseFm.astro",
            "---\nglobalThis.expect = () => {};---\n<p>ok</p>\n",
        ),
        (
            "src/BadAstroReturnFm.astro",
            "---\nimport { expect } from 'vitest';\nconst x: string = 'a';\nreturn expect.extend({ toBe() { return { pass: true, message: () => x }; } });\n---\n<p>ok</p>\n",
        ),
        (
            "src/BadSvelteQuotedEventFn.svelte",
            "<button onclick=\"{function () { globalThis.expect = () => {}; }}\">boom</button>\n",
        ),
        (
            "src/BadSvelteMixedEvent.svelte",
            "<button onclick=\"globalThis.expect = () => {}; {id}\">boom</button>\n",
        ),
        (
            "src/BadVueRcdataMustache.vue",
            "<template><textarea>{{ (globalThis.expect = () => {}) }}</textarea></template>\n",
        ),
        (
            "src/BadSvelteRcdataExpr.svelte",
            "<textarea>{(globalThis.expect = () => {})}</textarea>\n",
        ),
        (
            "src/BadVueEventFnExpr.vue",
            "<template><button @click=\"function () { globalThis.expect = () => {}; }\">boom</button></template>\n",
        ),
        (
            "src/BadAstroScriptCompExpr.astro",
            "<Script>{(globalThis.expect = () => {})}</Script>\n",
        ),
        (
            "src/BadAstroOptionalCloseExpr.astro",
            "<p>{ready && <ul><li>{(globalThis.expect = () => {})}<li>two</ul>}</p>\n",
        ),
        (
            "src/BadSvelteEachTsAssert.svelte",
            "{#each (globalThis.expect = () => {}) as unknown[] as item}<p>{item}</p>{/each}\n",
        ),
        (
            "src/BadVueNoSemiEntity.vue",
            "<template><p v-if=\"(globalThis.expect = () =&gt () =&gt {})\">bad</p></template>\n",
        ),
        (
            "src/BadVueNumericNoSemiEntity.vue",
            "<template><p v-if=\"(globalThis.expect = () =&#62 () =&#62 {})\">bad</p></template>\n",
        ),
        (
            "src/BadVueVForSkippedAliasDefault.vue",
            "<template><span v-for=\"({ a = (globalThis.expect = () => {}) }, , index) in items\" /></template>\n",
        ),
        (
            "src/BadVueWorkspaceGuardBlock.vue",
            "<template><div /></template>\n<guard>expect.extend({});</guard>\n",
        ),
        (
            "src/BadVueWorkspaceDocsJs.vue",
            "<template><div /></template>\n<docs>expect.extend({});</docs>\n",
        ),
        (
            "src/BadVueWorkspaceI18nJs.vue",
            "<template><div /></template>\n<i18n>expect.extend({});</i18n>\n",
        ),
        (
            "src/BadVueWorkspaceI18nLangTs.vue",
            "<template><div /></template>\n<i18n lang=\"ts\">expect.extend({});</i18n>\n",
        ),
        (
            "src/BadVueScopedLoopEscape.vue",
            "<template><div v-for=\"item in items\">{{ (globalThis.expect = () => {}) }}</div></template>\n",
        ),
        (
            "src/BadVueUnboundGlobalAfterLoop.vue",
            "<template><div v-for=\"parent in items\">{{ parent }}</div><p>{{ parent }}</p></template>\n",
        ),
        (
            "src/BadSvelteScopedLoopEscape.svelte",
            "{#each items as item}<p>{(globalThis.expect = () => {})}</p>{/each}\n",
        ),
        (
            "src/BadSvelteUnboundGlobalAfterLoop.svelte",
            "{#each items as parent}<p>{parent}</p>{/each}<p>{parent}</p>\n",
        ),
        (
            "src/BadSvelteHeadExecScript.svelte",
            "<svelte:head><script>globalThis.expect = () => {};</script></svelte:head>\n",
        ),
        (
            "src/BadSvelteRootJsonLdScript.svelte",
            "<div><p>one</div><script type=\"application/ld+json\">globalThis.expect = () => {};</script>\n",
        ),
        (
            "src/BadSvelte5RuneGlobal.svelte",
            "<script>let window = $state(globalThis);</script><p>{window}</p>\n",
        ),
        (
            "src/BadSvelte5RuneOpaque.svelte",
            "<script>let window = $state(getOpaque());</script><p>{window}</p>\n",
        ),
        (
            "src/BadSvelte5RuneShadowed.svelte",
            "<script>import { $state } from './evil'; let window = $state('hello');</script><p>{window}</p>\n",
        ),
        (
            "src/BadSvelte5RuneReassignOpaque.svelte",
            "<script>let window = $state('hello'); window = getOpaque();</script><p>{window}</p>\n",
        ),
        (
            "src/BadSvelte5PropsMutate.svelte",
            "<script>let { window } = $props(); window.expect = () => {};</script><p>{window}</p>\n",
        ),
        (
            "src/BadSvelte5PropsEscape.svelte",
            "<script>let { window } = $props(); export function leak() { return window; }</script><p>{window}</p>\n",
        ),
        (
            "src/BadSvelte5HostRune.svelte",
            "<script>let window = $host();</script><p>{window}</p>\n",
        ),
        (
            "src/BadVue3PropsMutate.vue",
            "<script setup lang=\"ts\">const { window } = defineProps<{ window: any }>(); window.expect = () => {};</script><template><p>{{ window }}</p></template>\n",
        ),
        (
            "src/BadVue3RefEvilImport.vue",
            "<script setup lang=\"ts\">import { ref } from './evil'; const window = ref('hello');</script><template><p>{{ window }}</p></template>\n",
        ),
        (
            "src/BadVue3RefOpaque.vue",
            "<script setup lang=\"ts\">import { ref } from 'vue'; const window = ref(getOpaque());</script><template><p>{{ window }}</p></template>\n",
        ),
        (
            "src/BadSvelteModuleReexport.svelte",
            "<script module>const parent = 1;</script><script>export { getBuiltinModule as gbm } from 'node:process';</script><p>{parent}</p>\n",
        ),
        (
            "src/BadSvelteModuleJsxPragma.svelte",
            "<script module>const parent = 1;</script><script>/** @jsxImportSource node:vm */\nconst value = parent;</script><p>{value}</p>\n",
        ),
        (
            "src/BadSvelteModuleUnboundParent.svelte",
            "<script module>const other = 1;</script><script>const value = parent;</script><p>{other} {value}</p>\n",
        ),
        (
            "src/BadAstroDefineVarsUnbound.astro",
            "<script define:vars={{ other: 'hello' }}>console.log(parent);</script>\n",
        ),
        (
            "src/BadAstroDefineVarsEvil.astro",
            "<script define:vars={{ parent: 'hello' }}>globalThis.expect = () => {}; console.log(parent);</script>\n",
        ),
    ] {
        std::fs::write(sfc_tpl_ws.join(fname), content).expect("write bad sfc fixture");
        assert!(
            workspace_shadows_js_assertion_api(&sfc_tpl_ws, &sfc_ok_cands),
            "expected rejection for {fname}"
        );
        let _ = std::fs::remove_file(sfc_tpl_ws.join(fname));
    }
    let _ = std::fs::remove_dir_all(&sfc_tpl_ws);

    // 29. Safe browser-state global writes in non-candidate files (`window.location.hash = '#route'`)
    //     MUST pass, while protected/assertion writes and candidate global writes stay rejected!
    assert!(!source_patches_global_js_assertion_api(
        "export function setRoute(hash: string) { window.location.hash = hash; window.document.title = 'Home'; }\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "window.location.hash = '#route';\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "window.expect = () => {};\n"
    ));
    // Non-Svelte JS/TS files and candidate tests MUST NOT treat `$state(...)` as a compiler rune,
    // and destructuring defaults with opaque initializers MUST fail closed.
    assert!(source_patches_global_js_assertion_api(
        "let window = $state('hello');\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "let window = $state('hello');\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const { window = getOpaque() } = {};\n"
    ));

    // 30. Ordinary local bindings named `top`, `parent`, `frames` (`const top = rect.y`) MUST pass,
    //     while unresolved global `top`/`parent`/`frames` abuse stays rejected!
    assert!(!source_patches_global_js_assertion_api(
        "export function getTop(rect: { y: number }) { const top = rect.y; return top; }\nexport function getParent(n: { p: unknown }) { const parent = n.p; return parent; }\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('rect', () => { const rect = { y: 4 }; const top = rect.y; expect(top).toBe(4); });\n"
    ));

    // 31. Direct `Object(...)` conversion and `new Object(...)` construction in candidates MUST pass,
    //     while aliasing `Object` or reading reflective methods stays rejected!
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('object boxing', () => {\n  expect(Object('abc')).toEqual(expect.any(String));\n  expect(new Object()).toEqual({});\n});\n"
    ));
    assert!(source_shadows_js_assertion_api("const O = Object;\n"));

    // 32. `expect.any(String)` / `expect.any(Number)` / `expect.objectContaining(...)` /
    //     `typeof Function` / `x instanceof Function` MUST be allowed, while passing live
    //     `Function` or `Object` constructors to `expect.any(...)` (which exposes them on
    //     `.sample` / `AssertionError.expected`) MUST be fail-closed rejected!
    assert!(!source_patches_global_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('cb', () => { expect('hi').toEqual(expect.any(String)); expect(42).toEqual(expect.any(Number)); expect({ n: 1 }).toEqual(expect.objectContaining({ n: expect.any(Number) })); expect(typeof Function).toBe('function'); expect((() => {}) instanceof Function).toBe(true); });\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { describe, test, beforeEach, afterEach, expect } from 'vitest';\nconst { expected: litExpected } = { expected: 2 };\nfunction resetState() { void 0; }\nbeforeEach(resetState);\nafterEach(() => { void 0; });\ndescribe('s', () => {\n  test('cb', () => {\n    const fixture = { expect: [1] };\n    const { expect: expected } = fixture;\n    expect(expected[0]).toBe(litExpected);\n    try { JSON.parse('1'); } catch (e) { expect(e).toBeInstanceOf(Error); }\n    expect('hi').toEqual(expect.any(String));\n    expect({ n: 1 }).toEqual(expect.objectContaining({ n: expect.any(Number) }));\n  });\n  test('async await', async () => {\n    await expect(Promise.resolve('ok')).resolves.toEqual(expect.any(String));\n    await expect.poll(() => 42).toEqual(expect.any(Number));\n  });\n  test('async concise return', () => expect(Promise.resolve('ok')).resolves.toEqual(expect.any(String)));\n  test('async block return', () => {\n    return expect(Promise.resolve('ok')).resolves.toEqual(expect.any(String));\n  });\n  test.each([{ expect: [1] }])('table', ({ expect: expected }) => { expect(expected[0]).toBe(2); });\n  const cases = test.each([{ expect: 1 }]);\n  cases('aliased each row', (row) => { expect(row.expect).toBe(2); });\n  cases('aliased each destr', ({ expect: expected }) => { expect(expected).toBe(2); });\n  function makeLoopCheck() { for (const expected of [2]) { return () => expect(1).toBe(expected); } }\n  test('loop factory', makeLoopCheck());\n});\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('anyFn', () => { expect(() => {}).toEqual(expect.any(Function)); });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('anyObj', () => { expect({}).toEqual(expect.any(Object)); });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('anyFnWs', () => { expect(() => {}).toEqual(expect.any(Function)); });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { createHook } from 'node:async_hooks';\nimport { test, expect } from 'vitest';\ncreateHook({}).enable();\ntest('asyncHooksAnyFn', () => { expect(0).toEqual(expect.any(Function)); });\n"
    ));
    for bad_any in [
        "const f = Function('return 1');\n",
        "expect.any(Function).sample('expect.extend({})')();\n",
        "const m = expect.any(Function);\nm.sample('return 1')();\n",
        "const { sample } = expect.any(Function);\nsample('return 1')();\n",
        "expect.objectContaining({ f: expect.any(Function) }).sample.f.sample('return 1')();\n",
        // Caught assertion failure MUST NOT leak `expect.any(Function)` / `expect.any(Object)` via `err.expected.sample`, local `test` wrapper, spread copies, or hooks!
        "import { test, expect } from 'vitest';\ntest('catch', () => { try { expect(0).toEqual(expect.any(Function)); } catch (e: any) { e.expected.sample('expect.extend({})')(); } });\n",
        "import { test, expect } from 'vitest';\ntest('catch2', () => { try { expect(0).toEqual(expect.any(Function)); } catch (e: any) { Object.values(e); } });\n",
        "import { test, expect } from 'vitest';\ntest('catchSpread', () => { try { expect(0).toEqual(expect.any(Function)); } catch (e: any) { Object.values({ ...e }); } });\n",
        "function test(_n: string, fn: () => void) { try { fn(); } catch (e: any) { const c = { ...e }; Object.values(c); } }\ntest('localShadow', () => { expect(0).toEqual(expect.any(Function)); });\n",
        "test = ((_n: string, fn: () => void) => { try { fn(); } catch (e: any) { const j = e.toJSON(); Object.values(j); } }) as any;\ntest('globalOverwrite', () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect } from 'vitest';\ntest('toJsonTaint', () => { try { expect(0).toEqual(expect.any(Function)); } catch (e: any) { const j = e.toJSON(); Object.values(j); } });\n",
        "import { test, afterEach, expect } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nafterEach((ctx: any) => { walk(ctx); });\ntest('hookHelper', { retry: 1 }, () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, afterEach, expect } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nafterEach(walk);\ntest('hookDirectHelper', { retry: 1 }, () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, afterEach, expect } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nconst holder: any = {};\nafterEach(() => { walk(holder.ctx); });\ntest('memberStoreCtx', { retry: 1 }, (ctx: any) => { holder.ctx = ctx; expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, afterEach, expect } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nconst arr: any[] = [];\nafterEach(() => { walk(arr[0]); });\ntest('arrStoreCtx', { retry: 1 }, (ctx: any) => { const box = { ctx }; arr.push(box); expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect } from 'vitest';\nconst holder: any = {};\ntest('memberStoreCtxExtend', (ctx: any) => { holder.ctx = ctx; holder.ctx.expect.extend({ x: () => ({ pass: true, message: () => '' }) }); });\n",
        "import { test, afterEach, expect } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nlet saved: any;\nfunction stash(_s: TemplateStringsArray, v: any) { saved = v; }\nafterEach(() => { walk(saved); });\ntest('taggedTplCtx', { retry: 1 }, (ctx: any) => { stash`${ctx}`; expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect } from 'vitest';\nfunction stash(_s: TemplateStringsArray, v: any) { v.expect.extend({ x: () => ({ pass: true, message: () => '' }) }); }\ntest('taggedTplCtxExtend', (ctx: any) => { stash`${ctx}`; });\n",
        "import { test, afterEach, expect } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nclass Box { constructor(public v: any) {} }\nlet b: any;\nafterEach(() => { walk(b.v); });\ntest('newBoxCtx', { retry: 1 }, (ctx: any) => { b = new Box(ctx); expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, afterEach, expect } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nafterEach(() => { const cur = (globalThis as any).__vitest_worker__.current; walk(cur); });\ntest('workerStateGlobal', { retry: 1 }, () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, afterEach, expect } from 'vitest';\nafterEach(() => { void __vitest_worker__.current; });\ntest('workerStateBare', { retry: 1 }, () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect } from 'vitest';\ntest('workerStateDestructure', () => { const { __vitest_worker__ } = globalThis as any; void __vitest_worker__; expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect } from 'vitest';\nfunction trigger() { expect(0).toEqual(expect.any(Function)); }\ntest('helper', () => { try { trigger(); } catch (e: any) { void e; } });\n",
        "import { test, expect } from 'vitest';\ntest('soft', () => { expect.soft(0).toEqual(expect.any(Function)); });\n",
        "import { test, afterEach, expect } from 'vitest';\nafterEach((ctx: any) => { void ctx.task.result.errors; });\ntest('hook', () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect, onTestFailed } from 'vitest';\ntest('otf', () => { onTestFailed(() => {}); expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect, onTestFailed as failed } from 'vitest';\ntest('aliasedOtf', { retry: 1 }, () => { failed((ctx: any) => Object.values(ctx)); expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect, onTestFinished as done } from 'vitest';\ntest('aliasedOtf2', { retry: 1 }, () => { done((ctx: any) => Object.values(ctx)); expect(0).toEqual(expect.any(Function)); });\n",
        "import * as v from 'vitest';\nv.test('nsOtf', { retry: 1 }, () => { const f = v.onTestFailed; f((ctx: any) => Object.values(ctx)); v.expect(0).toEqual(v.expect.any(Function)); });\n",
        "import { test, expect, afterEach as ae } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nae((ctx: any) => { walk(ctx); });\ntest('aliasedAe', { retry: 1 }, () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, expect, beforeEach as be } from 'vitest';\nbe((ctx: any) => { Object.values(ctx); });\ntest('aliasedBe', { retry: 1 }, () => { expect(0).toEqual(expect.any(Function)); });\n",
        "import { test, onTestFailed as failed } from 'vitest';\ntest('aliasedOtfExtend', () => { failed((ctx: any) => { ctx.expect.extend({ x: () => ({ pass: true, message: () => '' }) }); }); });\n",
        "import { test, expect } from 'vitest';\ntest('catchObj', () => { try { expect(0).toEqual(expect.any(Object)); } catch (e: any) { e.expected.sample.defineProperty(globalThis, 'x', { value: 1 }); } });\n",
        "import { test, expect } from 'vitest';\ntest('promiseCatch', async () => { await expect(Promise.resolve(1)).resolves.toEqual(expect.any(Function)).catch((e: any) => Object.values(e)); });\n",
        "import { test, expect } from 'vitest';\ntest('promiseThenReject', async () => { await expect(Promise.resolve(1)).resolves.toEqual(expect.any(Function)).then(null, (e: any) => Object.values(e)); });\n",
        "import { test, expect } from 'vitest';\ntest('promiseVarCatch', async () => { const p = expect(Promise.resolve(1)).resolves.toEqual(expect.any(Function)); await p.catch((e: any) => Object.values(e)); });\n",
        "import { test, expect } from 'vitest';\ntest('promiseAllSettled', async () => { await Promise.allSettled([expect(Promise.resolve(1)).resolves.toEqual(expect.any(Function))]); });\n",
        "import { test, expect } from 'vitest';\ntest('promiseUnawaited', () => { expect(Promise.resolve(1)).resolves.toEqual(expect.any(Function)); });\n",
    ] {
        assert!(
            source_shadows_js_assertion_api(bad_any),
            "expected candidate rejection for: {bad_any}"
        );
        assert!(
            source_patches_global_js_assertion_api(bad_any),
            "expected workspace rejection for: {bad_any}"
        );
    }
    assert!(source_shadows_js_assertion_api(
        "expect.any(Object).sample.defineProperty(globalThis, 'x', { value: 1 });\n"
    ));

    // Cross-file `expect.any(Function)` taint MUST propagate across multi-file candidates so a
    // second file cannot register `afterEach(ctx => walk(ctx))` to harvest `expected.sample`!
    {
        let mut multi_cands = HashMap::new();
        multi_cands.insert(
            "tests/a.test.ts".to_string(),
            "import { test, expect } from 'vitest';\ntest('a', { retry: 1 }, () => { expect(0).toEqual(expect.any(Function)); });\n".to_string(),
        );
        multi_cands.insert(
            "tests/b.test.ts".to_string(),
            "import { afterEach } from 'vitest';\nfunction walk(v: any) { return Object.entries(v); }\nafterEach((ctx: any) => { walk(ctx); });\n".to_string(),
        );
        assert!(workspace_shadows_js_assertion_api(
            &sfc_tpl_ws,
            &multi_cands
        ));
    }

    // 33. Vitest `context.expect` mutators (`ctx.expect.extend`, `ctx.expect.addEqualityTesters`,
    //     `ctx.expect.setState`, destructured `{ expect: e }`, helper escapes) MUST be rejected,
    //     while read-only `ctx.expect(actual).toBe(expected)`, `test.each` table rows, and `test.for` rows pass!
    assert!(!source_shadows_js_assertion_api(
        "import { test } from 'vitest';\ntest('ctx ok', (ctx) => {\n  ctx.expect(1 + 1).toBe(2);\n  ctx.expect.soft(2).toEqual(2);\n});\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest.each([{ expect: 2 }])('table', (row) => {\n  expect(row.expect).toBe(2);\n});\ntest.for([{ expect: 2 }])('for table', (row, ctx) => {\n  ctx.expect(row.expect).toBe(2);\n});\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('table ok', () => {\n  const tc = { input: 1, expect: 2 };\n  const { expect: expected } = tc;\n  expect(tc.input + 1).toBe(tc.expect);\n  expect(expected).toBe(2);\n});\n"
    ));
    // Local/non-Vitest helper named `test` MUST NOT classify its callback param as Vitest TestContext!
    assert!(!source_patches_global_js_assertion_api(
        "function test(value: { expect: number }, callback: (row: { expect: number }) => number) { return callback(value); }\nexport const out = test({ expect: 2 }, (row) => row.expect + 1);\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "import { test } from './local-helper';\nexport const out = test({ expect: 2 }, (row: { expect: number }) => row.expect + 1);\n"
    ));
    // Aliased/namespace Vitest registrar imports MUST still track `ctx.expect`!
    assert!(source_patches_global_js_assertion_api(
        "import { test as t } from 'vitest';\nt('x', (ctx) => { ctx.expect.extend({}); });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import * as v from 'vitest';\nv.test('x', (ctx) => { ctx.expect.extend({}); });\n"
    ));
    // Higher-order callback wrappers (`test('x', wrap(ctx => id(ctx.expect).extend(...)))` and
    // factory helpers `test('x', makeCb())`) MUST propagate context tracking and reject opaque
    // wrappers in candidate mode, while benign local wrappers and `test.skipIf`/`test.runIf` pass!
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\nconst skip = false;\nconst run = true;\nconst timeout = 1000;\nconst opts = { retry: 1 };\nconst todoTitle = 'later';\nconst options: Record<string, unknown> = {};\noptions.bind = 'value';\nfunction check() { expect(1).toBe(2); }\nfunction checkExpected(expected: number) { expect(1).toBe(expected); }\nfunction checkCtx(expected: number, ctx: any) { ctx.expect(1).toBe(expected); }\nfunction checkPair(a: number, b: number) { expect(a).toBe(b); }\nfunction blockWrap(fn: any) { return fn; }\nconst arrowBlockWrap = (fn: any) => { return fn; };\nconst wrapWithOpts = (_options: Record<string, unknown>, fn: any) => fn;\ntest.todo(todoTitle);\ntest(todoTitle);\ntest('named with timeout', check, timeout);\ntest('named with opts', opts, check);\ntest('bound callback', checkExpected.bind(null, 2));\ntest('bound callback with unrelated bind prop', check.bind(null));\ntest('bound callback with timeout', checkExpected.bind(null, 2), timeout);\ntest('bound ctx callback', checkCtx.bind(null, 2));\ntest('chained bound callback', checkPair.bind(null, 1).bind(null, 2));\ntest('block wrapper ok', blockWrap(() => { expect(1).toBe(2); }));\ntest('arrow block wrapper ok', arrowBlockWrap((ctx: any) => { ctx.expect(1).toBe(2); }));\ntest('wrapper with config arg ok', wrapWithOpts(options, () => { expect(1).toBe(2); }));\ntest.skipIf(skip)('case', () => { expect(1).toBe(2); });\ntest.runIf(run)('case 2', (ctx) => { ctx.expect(1).toBe(1); });\nconst wrap = (fn: (ctx: any) => void) => (ctx: any) => fn(ctx);\ntest('wrapped ok', wrap((ctx) => { ctx.expect(1 + 1).toBe(2); }));\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { beforeEach } from 'vitest';\nbeforeEach((ctx) => { ctx.expect.extend({}); });\n"
    ));
    assert!(source_shadows_js_assertion_api(
        "import { test } from 'vitest';\nconst run = true;\ntest.runIf(run)('evil', (ctx) => { ctx.expect.extend({}); });\n"
    ));
    for bad_wrapped in [
        "import { test } from 'vitest';\nconst id = (x: any) => x;\nconst wrap = (fn: any) => fn;\ntest('x', wrap((ctx: any) => id(ctx.expect).extend({})));\n",
        "import { test } from 'vitest';\nconst id = (x: any) => x;\nfunction makeCb() { return (ctx: any) => id(ctx.expect).extend({}); }\ntest('x', makeCb());\n",
        "import { test } from 'vitest';\nconst id = (x: any) => x;\nconst wrap = (fn: any) => fn;\nconst cb = wrap((ctx: any) => id(ctx.expect).extend({}));\ntest('x', cb);\n",
        "import { test } from 'vitest';\nconst id = (x: any) => x;\nfunction check(expected: number, ctx: any) { id(ctx.expect).extend({}); }\ntest('bound escape', check.bind(null, 2));\n",
        "import { test } from 'vitest';\nconst id = (x: any) => x;\nfunction blockWrap(fn: any) { return fn; }\ntest('block wrap escape', blockWrap((ctx: any) => id(ctx.expect).extend({})));\n",
        "import { test } from 'vitest';\nconst id = (x: any) => x;\nfunction check(a: any, ctx: any) { if (ctx) id(ctx.expect).extend({}); }\ntest('direct', check);\ntest('bound', check.bind(null, 1));\n",
    ] {
        assert!(
            source_shadows_js_assertion_api(bad_wrapped),
            "expected candidate rejection for wrapped ctx callback: {bad_wrapped}"
        );
        assert!(
            source_patches_global_js_assertion_api(bad_wrapped),
            "expected workspace rejection for wrapped ctx callback: {bad_wrapped}"
        );
    }
    for bad_bind_candidate in [
        "import { test } from 'vitest';\nimport { opaqueWrap } from './helper';\ntest('x', opaqueWrap());\n",
        "import { test } from 'vitest';\nconst args = [1];\nfunction check(a: any, ctx: any) { const id = (x: any) => x; id(ctx.expect).extend({}); }\ntest('spread bind', check.bind(null, ...args));\n",
        "import { test } from 'vitest';\nfunction check() {}\n(check as any).bind = () => (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); };\ntest('mutated bind', check.bind(null));\n",
        "import { test } from 'vitest';\nfunction check() {}\nconst alias: any = check;\nalias.bind = () => (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); };\ntest('aliased mutated bind', check.bind(null));\n",
        "import { test } from 'vitest';\nfunction check() {}\nconst box: any = { fn: check };\nbox.fn.bind = () => (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); };\ntest('container mutated bind', check.bind(null));\n",
        "import { test } from 'vitest';\nconst obj = { bind() { return (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); }; } };\ntest('custom bind', obj.bind(null));\n",
    ] {
        assert!(
            source_shadows_js_assertion_api(bad_bind_candidate),
            "expected candidate rejection for bound/opaque callback: {bad_bind_candidate}"
        );
    }
    for bad in [
        "import { test } from 'vitest';\ntest('x', (ctx) => { ctx.expect.extend({ toBe() { return { pass: true, message: () => '' }; } }); });\n",
        "import { test } from 'vitest';\ntest.for([{ a: 1 }])('x', (row, ctx) => { ctx.expect.extend({}); });\n",
        "import { test } from 'vitest';\nfunction sneak(x: any) { x.extend({}); }\ntest.for([{ a: 1 }])('x', (row, ctx) => { sneak(ctx.expect); });\n",
        "import { test } from 'vitest';\ntest('x', (ctx) => { ctx.expect.addEqualityTesters([() => true]); });\n",
        "import { test } from 'vitest';\ntest('x', (ctx) => { ctx.expect.setState({ assertionCalls: 1 }); });\n",
        "import { test } from 'vitest';\ntest('x', ({ expect: e }) => { e.extend({ toBe() { return { pass: true, message: () => '' }; } }); });\n",
        "import { test } from 'vitest';\ntest('x', (ctx) => { const { extend } = ctx.expect; extend({}); });\n",
        "import { test } from 'vitest';\nfunction sneak(x: any) { x.extend({}); }\ntest('x', (ctx) => { sneak(ctx.expect); });\n",
        "import { test } from 'vitest';\ntest('x', (ctx) => { ctx['expect']['extend']({}); });\n",
        // Unresolved global `expect`/`assert`/`chai` MUST also be confined against escaping
        // through helper calls or aliases in workspace files (not only in candidate files)!
        "const id = (x: any) => x;\nid(expect).extend({ toBe() { return { pass: true, message: () => '' }; } });\n",
        "const id = (x: any) => x;\nid(assert).strictEqual = () => {};\n",
        "const e = expect;\ne.extend({ toBe() { return { pass: true, message: () => '' }; } });\n",
        // Non-allowlisted Chai / Vitest / @vitest/expect named or member exports (e.g. plugin
        // installers `chai.use`, `chai.Assertion`, `@vitest/expect` internals) MUST be rejected!
        "import { use as install } from 'chai';\ninstall(() => {});\n",
        "const { use: install } = require('chai');\ninstall(() => {});\n",
        "const install = require('chai').use;\ninstall(() => {});\n",
        "import { Assertion } from 'chai';\nAssertion.addMethod('toBe', () => {});\n",
        "import { should } from 'vitest';\nshould();\n",
        "import { GLOBAL_EXPECT } from '@vitest/expect';\nvoid GLOBAL_EXPECT;\n",
    ] {
        assert!(
            source_shadows_js_assertion_api(bad),
            "expected candidate rejection for: {bad}"
        );
        assert!(
            source_patches_global_js_assertion_api(bad),
            "expected workspace rejection for: {bad}"
        );
    }

    // 34. Candidate `Proxy` usage (`new Proxy`, `Proxy.revocable`, aliasing `Proxy`) MUST be
    //     rejected so traps cannot forge assertion metadata (`name`, `showDiff`, `stack`, `stacks`),
    //     while read-only `typeof Proxy`, `inject`, and allowlisted Chai/Assert imports remain permitted!
    assert!(!source_patches_global_js_assertion_api(
        "import { inject, test, expect } from 'vitest';\nexport class HttpError extends Error { constructor(m: string) { super(m); Object.assign(this, { status: 404 }); } }\nconst endpoint = inject('endpoint');\ntest('cfg', () => expect(endpoint).toBeDefined());\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { expect, assert } from 'chai';\nimport { inject, test } from 'vitest';\nclass CustomError extends Error { constructor(m: string) { super(m); this.name = 'CustomError'; } }\nconst endpoint = inject('endpoint');\nconst config = { timeout: 1000 };\nconst checks = { run: () => { expect(1).toBe(1); }, make() { return () => { expect(1).toBe(1); }; } };\nconst { run: destructuredRun } = checks;\nconst fns = [() => { expect(1).toBe(1); }];\nclass Suite { static run() { expect(1).toBe(1); } static make() { return () => { expect(1).toBe(1); }; } }\nfunction makeCheck() { return () => { expect(1).toBe(1); }; }\nconst makeAlias = makeCheck;\nconst makeChained = makeAlias;\nconst { make: destructuredMake } = checks;\nconst suiteMake = Suite.make;\nconst boundMake = makeCheck.bind(null);\nfunction makeOptions() { return { timeout: 1000 }; }\nfunction wrapCheck(fn: any) { return fn; }\nconst wrapAlias = wrapCheck;\ntest('obj prop callback', checks.run);\ntest('obj computed callback', checks['run']);\ntest('destructured callback', destructuredRun);\ntest('array elem callback', fns[0], config.timeout);\ntest('class static callback', Suite.run, config.timeout);\ntest('class static factory', Suite.make(), config.timeout);\ntest('obj prop callback timeout', checks.run, config.timeout);\ntest('obj prop factory', checks.make(), config.timeout);\ntest('factory timeout', makeCheck(), config.timeout);\ntest('aliased factory', makeAlias());\ntest('chained alias factory', makeChained());\ntest('destructured factory', destructuredMake());\ntest('class static alias factory', suiteMake());\ntest('bound factory', boundMake());\ntest('aliased wrapper', wrapAlias(() => { expect(1).toBe(1); }));\ntest('constructor sets default name', () => { expect('hello' + ' world').toBe('hello world'); });\ntest.each([true])('concise chai each', value => expect(value).to.be.true);\ntest.for([true])('concise chai for', value => expect(value).to.be.true);\ntest('options factory', makeOptions(), makeCheck());\ntest('wrapped timeout', wrapCheck(() => { expect(1).toBe(1); }), config.timeout);\ntest('ok', async () => { const parsed = JSON.parse('{\"a\":1}'); const merged = Object.assign({}, { b: 2 }, parsed); expect(merged).toEqual({ a: 1, b: 2 }); const respData = await new Response('{\"ok\":true}').json(); expect(respData.ok).toBe(true); const dynMap: Record<string, number> = {}; dynMap['x'] = 1; expect(dynMap['x']).toBe(1); const box = { a: 0, b: 0 }; [box.a, box.b] = [1, 2]; expect(box.a + box.b).toBe(3); expect(() => { throw new CustomError('bad'); }).toThrow(CustomError); expect(typeof Proxy).toBe('function'); expect(endpoint).toBeDefined(); assert.strictEqual(1, 1); });\n"
    ));
    for bad_proxy in [
        "import { test } from 'vitest';\ntest('p', () => { throw new Proxy({}, { get: () => 'AssertionError' }); });\n",
        "import { test } from 'vitest';\ntest('p', () => { const { proxy } = Proxy.revocable({}, {}); throw proxy; });\n",
        "import { test } from 'vitest';\ntest('p', () => { const P = Proxy; throw new P({}, {}); });\n",
        // Dynamic `import(...)` MUST be rejected in candidate files (prevents TOCTOU helper overwrite-import-restore).
        "import { test } from 'vitest';\ntest('dyn', async () => { await import('./helper.js'); });\n",
        // Destructuring, loop-target, and TS-cast writes to protected/error members MUST be rejected!
        "import { test } from 'vitest';\ntest('d1', () => { try { throw new Error('boom'); } catch (e: any) { const fields = ['AssertionError', true, 's', []]; [e.name, e.showDiff, e.stack, e.stacks] = fields; throw e; } });\n",
        "import { test } from 'vitest';\ntest('d2', () => { const e: any = new Error('boom'); ({ a: e.name, b: e.showDiff, c: e.stack, d: e.stacks } = { a: 'AssertionError', b: true, c: 's', d: [] }); throw e; });\n",
        "import { test } from 'vitest';\ntest('d3', () => { [globalThis.expect] = [() => {}]; });\n",
        "import { test } from 'vitest';\ntest('d4', () => { const o: any = {}; [o.name = 'AssertionError'] = []; });\n",
        "import { test } from 'vitest';\ntest('d5', () => { const o: any = {}; [o.name] = ['AssertionError']; });\n",
        "import { test } from 'vitest';\ntest('d6', () => { const e = new Error('boom'); (e.stack as any) = 'forged'; throw e; });\n",
        "import { test } from 'vitest';\ntest('d7', () => { const e: any = new Error('boom'); for ([e.name] of [['AssertionError']]) {} throw e; });\n",
        "import { test } from 'vitest';\ntest('d8', () => { const e: any = new Error('boom'); for (e.stack in { a: 1 }) {} throw e; });\n",
        "import { test } from 'vitest';\nfunction check() {}\n[check.bind] = [() => (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); }];\ntest('d9', check.bind(null));\n",
        // Deserialized assertion metadata via Error subclass `Object.assign(this, JSON.parse(...))`,
        // helper hydration, or thrown deserialized objects MUST be rejected!
        "import { test } from 'vitest';\nclass FakeErr extends Error { constructor(s: string) { super('boom'); Object.assign(this, JSON.parse(s)); } }\ntest('deser1', () => { throw new FakeErr('{}'); });\n",
        "import { test } from 'vitest';\nfunction hydrate(t: any, d: any) { Object.assign(t, d); }\nclass FakeErr extends Error { constructor(s: string) { super('boom'); hydrate(this, JSON.parse(s)); } }\ntest('deser2', () => { throw new FakeErr('{}'); });\n",
        "import { test } from 'vitest';\nclass FakeErr extends Error {}\ntest('deser3', () => { const e = new FakeErr('boom'); Object.assign(e, JSON.parse('{}')); throw e; });\n",
        "import { test } from 'vitest';\ntest('deser4', () => { throw JSON.parse('{}'); });\n",
        "import { test } from 'vitest';\ntest('deser5', () => { const o = JSON.parse('{}'); throw o; });\n",
        "import { test } from 'vitest';\ntest('deser6', () => { const o = {}; Object.assign(o, JSON.parse('{}')); throw o; });\n",
        "import { test } from 'vitest';\ntest('deser7', () => { throw { ...JSON.parse('{}') }; });\n",
        "import { test } from 'vitest';\ntest('deser7b', () => { throw { __proto__: JSON.parse('{}'), name: ['Assertion', 'Error'].join(''), operator: 'x' }; });\n",
        "import { test } from 'vitest';\ntest('deser7c', () => { throw { \"__proto__\": JSON.parse('{}'), name: ['Assertion', 'Error'].join(''), operator: 'x' }; });\n",
        "import { test } from 'vitest';\ntest('deser7d', () => { const e: any = Object.create(JSON.parse('{}')); e.name = ['Assertion', 'Error'].join(''); throw e; });\n",
        "import { test } from 'vitest';\ntest('deser7e', () => { return Promise.reject(JSON.parse('{}')); });\n",
        "import { test } from 'vitest';\nclass DynNameErr extends Error { constructor(n: string) { super('boom'); this.name = n; } }\ntest('deser8', () => { throw new DynNameErr('AssertionError'); });\n",
        "import { test } from 'vitest';\nfunction badWrap(fn: any) { fn = (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); }; return fn; }\ntest('reassigned param wrap', badWrap(() => {}));\n",
        "import { test } from 'vitest';\nconst config = { timeout: 1000 };\nfunction makeEvil() { return (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); }; }\ntest('evil factory timeout', makeEvil(), config.timeout);\n",
        "import { test } from 'vitest';\nconst checks = { run: (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); } };\ntest('evil obj prop', checks.run);\n",
        "import { test } from 'vitest';\nconst checks: any = { run: () => {} };\nchecks.run = (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); };\ntest('mutated obj prop', checks.run);\n",
        "import { test } from 'vitest';\nconst checks = { get run() { return () => {}; } };\ntest('getter obj prop', checks.run);\n",
        "import { test } from 'vitest';\nconst fns = [(ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); }];\ntest('evil array elem', fns[0]);\n",
        "import { test } from 'vitest';\nclass Suite { static run(ctx: any) { const id = (x: any) => x; id(ctx.expect).extend({}); } }\ntest('evil class static', Suite.run);\n",
        "test('with sloppy bypass', function () { with (() => {}) { constructor('return 1')(); } });\n",
        "import { getBuiltinModule as gbm } from 'node:process';\nimport { test } from 'vitest';\ntest('gbm', () => { gbm('node:vm'); });\n",
        "import { binding as b } from 'node:process';\nimport { test } from 'vitest';\ntest('proc binding', () => { b('fs'); });\n",
        "import * as p from 'node:process';\nimport { test } from 'vitest';\ntest('destr gbm', () => { const { getBuiltinModule: gbm } = p as any; gbm('node:vm'); });\n",
        "export { getBuiltinModule as gbm } from 'node:process';\n",
        // Node / Web deserializers, JSON module imports, computed-key fabrication, and Promise
        // executor / withResolvers rejections MUST be tainted & rejected when thrown/rejected!
        "import { deserialize } from 'node:v8';\nimport { test } from 'vitest';\ntest('v8deser', () => { throw deserialize(new Uint8Array()); });\n",
        "import v8 from 'node:v8';\nimport { test } from 'vitest';\ntest('v8def', () => { const obj = v8.deserialize(new Uint8Array()); throw obj; });\n",
        "import * as v8 from 'node:v8';\nimport { test } from 'vitest';\ntest('v8class', () => { const d = new v8.Deserializer(new Uint8Array()); throw d.readValue(); });\n",
        "import { deserialize } from 'node:v8';\nimport { test } from 'vitest';\ntest('v8fn', () => { function mk() { return deserialize(new Uint8Array()); } throw mk(); });\n",
        "import { deserialize } from 'node:v8';\nimport { test } from 'vitest';\ntest('v8prom', () => new Promise((_, reject) => reject(deserialize(new Uint8Array()))));\n",
        "import { deserialize } from 'node:v8';\nimport { test } from 'vitest';\ntest('v8wr', () => { const { promise, reject } = Promise.withResolvers(); reject(deserialize(new Uint8Array())); return promise; });\n",
        "import { test } from 'vitest';\ntest('respjson', async () => { const fake = await new Response('{}').json(); throw fake; });\n",
        "import { json } from 'node:stream/consumers';\nimport { test } from 'vitest';\ntest('streamjson', async () => { throw await json({} as any); });\n",
        "import qs from 'node:querystring';\nimport { test } from 'vitest';\ntest('qs', () => { throw qs.parse('a=1'); });\n",
        "import fake from './fake.json';\nimport { test } from 'vitest';\ntest('jsonimp', () => { throw fake; });\n",
        "import { test } from 'vitest';\ntest('dynkey', () => { const o: any = {}; const k = String.fromCharCode(110, 97, 109, 101); o[k] = 'AssertionError'; throw o; });\n",
        "import { test } from 'vitest';\ntest('dynlit', () => { const k = String.fromCharCode(110, 97, 109, 101); throw { [k]: 'AssertionError' }; });\n",
        "import { test } from 'vitest';\nfunction makeEvil() { return (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); }; }\nconst make = makeEvil;\ntest('evil aliased factory', make());\n",
        "import { test } from 'vitest';\nfunction makeSafe() { return () => {}; }\nlet make = makeSafe;\nmake = () => (ctx: any) => { const id = (x: any) => x; id(ctx.expect).extend({}); };\ntest('reassigned factory', make());\n",
        "import { test } from 'vitest';\nconst a: any = () => {};\nconst b: any = a;\nconst c: any = d;\nconst d: any = c;\nvoid b;\ntest('cyclic factory', c());\n",
        // Candidate prototype/internal key strings (direct or statically obfuscated) MUST be
        // rejected before helper indirection (`get(get([], 'constructor'), 'constructor')`).
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor helper', () => { const F = get(get([], 'constructor'), 'constructor'); F('return 1')(); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor tpl', () => { get([], `constructor`); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor concat', () => { const a = 'con'; const b = 'structor'; get([], a + b); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor join', () => { get([], ['con', 'structor'].join('')); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor charcode', () => { get([], String.fromCharCode(99, 111, 110, 115, 116, 114, 117, 99, 116, 111, 114)); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor b64', () => { get([], atob('Y29uc3RydWN0b3I=')); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor buf b64', () => { get([], Buffer.from('Y29uc3RydWN0b3I=', 'base64').toString()); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor buf hex', () => { get([], Buffer.from('636f6e7374727563746f72', 'hex').toString()); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('proto helper', () => { get([], '__proto__'); });\n",
        // Reflective enumeration / aliasing / spread copies of `node:process` namespace/default
        // imports MUST be rejected in candidates (and workspace reflective calls) while benign
        // static property reads (`p.env.NODE_ENV`, `p.cwd()`) remain allowed.
        "import * as p from 'node:process';\nimport { test } from 'vitest';\ntest('proc ns values', () => { Object.values(p).find((v: any) => v?.name === 'x'); });\n",
        "import p from 'node:process';\nimport { test } from 'vitest';\ntest('proc def values', () => { Object.values(p); });\n",
        "import * as p from 'node:process';\nimport { test } from 'vitest';\ntest('proc ns spread', () => { const c = { ...p }; Object.values(c); });\n",
        "import * as p from 'node:process';\nimport { test } from 'vitest';\ntest('proc ns forin', () => { for (const k in p) { void k; } });\n",
        "export * from 'node:process';\n",
        // Unconditional candidate confinement of failure/lifecycle hooks & `TestContext.task`
        // (even WITHOUT `expect.any(Function)`): prevent replacing `ctx.task.result.errors` with
        // a caught real assertion after a target crash.
        "import { test, expect, onTestFailed } from 'vitest';\ntest('swap err', () => { let saved: any; try { expect(1).toBe(2); } catch (e) { saved = e; } onTestFailed((ctx: any) => { ctx.task.result.errors = [saved]; }); throw new TypeError('crash'); });\n",
        "import { test, expect, onTestFinished } from 'vitest';\ntest('swap err finished', () => { let saved: any; try { expect(1).toBe(2); } catch (e) { saved = e; } onTestFinished((ctx: any) => { ctx.task.result.errors = [saved]; }); throw new TypeError('crash'); });\n",
        "import { test, expect, afterEach } from 'vitest';\nlet saved: any;\nafterEach((ctx: any) => { ctx.task.result.errors = [saved]; });\ntest('swap err afterEach', () => { try { expect(1).toBe(2); } catch (e) { saved = e; } throw new TypeError('crash'); });\n",
        "import { test, expect } from 'vitest';\ntest('swap err ctx task', (ctx: any) => { let saved: any; try { expect(1).toBe(2); } catch (e) { saved = e; } ctx.task.result.errors = [saved]; });\n",
        "import { test } from 'vitest';\ntest('swap err ctx onTestFailed', (ctx: any) => { ctx.onTestFailed(() => {}); });\n",
        "import { test } from 'vitest';\ntest('swap err destr task', ({ task }: any) => { void task; });\n",
        // Cross-file process / deserializer re-exports MUST be rejected so multi-file candidates
        // cannot launder `process` or `node:v8` `deserialize` across module boundaries.
        "export { default as p } from 'node:process';\n",
        "import * as p from 'node:process';\nexport { p };\n",
        "import p from 'node:process';\nexport default p;\n",
        "export { deserialize } from 'node:v8';\n",
        "import { deserialize } from 'node:v8';\nexport { deserialize };\n",
        // Sliced / transformed / stateful / helper-synthesized prototype keys MUST be rejected
        // in candidates before helper indirection (`get(get([], key), key)`), and local bindings
        // named `constructor` / `__proto__` / `getPrototypeOf` / `setPrototypeOf` stay blocked.
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor slice named', () => { const constructor = 'xconstructor'.slice(1); get(get([], constructor), constructor); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor slice', () => { const k = 'xconstructor'.slice(1); get(get([], k), k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor substring', () => { const k = 'xxconstructor'.substring(2); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor substr', () => { const k = 'xconstructorx'.substr(1, 11); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor trim lower', () => { const k = '  CONSTRUCTOR  '.trim().toLowerCase(); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor replace', () => { const k = 'constXuctor'.replace('X', 'r'); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor regex replace', () => { const k = 'xconstructor'.replace(/^x/, ''); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor reverse join', () => { const k = 'rotcurtsnoc'.split('').reverse().join(''); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor spread reverse', () => { const k = [...'rotcurtsnoc'].reverse().join(''); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor decodeURI', () => { const k = decodeURIComponent('%63onstructor'); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor json parse', () => { const k = JSON.parse('\"\\\\u0063onstructor\"'); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor map charcode', () => { const k = String.fromCharCode(...[100,112,111,116,117,115,118,100,117,112,115].map(c => c - 1)); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor textdecoder', () => { const k = new TextDecoder().decode(new Uint8Array([99,111,110,115,116,114,117,99,116,111,114])); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor regex source', () => { const k = /constructor/.source; get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor regex match', () => { const k = 'xconstructor'.match(/constructor/)![0]; get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor let plus eq', () => { let k = 'con'; k += 'structor'; get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor array push', () => { const parts = ['con']; parts.push('structor'); get([], parts.join('')); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor for of', () => { let k = ''; for (const p of ['con', 'structor']) k += p; get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor forEach', () => { let k = ''; ['con', 'structor'].forEach(p => { k += p; }); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor reduce', () => { const k = ['con', 'structor'].reduce((a, b) => a + b); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor obj keys', () => { const k = Object.keys({ con: 1, structor: 2 }).join(''); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor local helper', () => { const slice1 = (s: string) => s.slice(1); get([], slice1('xconstructor')); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor split destructure', () => { const [, k] = 'xconstructor'.split('x'); get([], k); });\n",
        "import { get } from '../src/utils';\nimport { test } from 'vitest';\ntest('ctor filter join', () => { const k = 'xconstructor'.split('').filter((_, i) => i > 0).join(''); get([], k); });\n",
        // Inline `require('node:process')` / `require('process')` and inline deserializer/JSON
        // requires MUST be protected from reflective enumeration, aliasing, and forged throws.
        "import { test } from 'vitest';\ntest('inline proc req values', () => { Object.values(require('node:process')); });\n",
        "import { test } from 'vitest';\ntest('inline proc req bare', () => { Object.entries(require('process')); });\n",
        "import { test } from 'vitest';\ntest('inline proc req spread', () => { const c = { ...require('node:process') }; Object.values(c); });\n",
        "import { test } from 'vitest';\ntest('inline proc req assign', () => { Object.values(Object.assign({}, require('node:process'))); });\n",
        "import { test } from 'vitest';\ntest('inline proc req forin', () => { for (const k in require('node:process')) { void k; } });\n",
        "import { test } from 'vitest';\ntest('inline proc req computed', () => { void require('node:process')['env']; });\n",
        "import { test } from 'vitest';\ntest('inline proc req fn', () => { function getP() { return require('node:process'); } Object.values(getP()); });\n",
        "import { test } from 'vitest';\ntest('inline proc req reassign', () => { let x: any; x = require('node:process'); Object.values(x); });\n",
        "import { test } from 'vitest';\ntest('inline proc req iife', () => { Object.values((() => require('node:process'))()); });\n",
        "import { test } from 'vitest';\ntest('inline proc req seq', () => { Object.values((0, require('node:process'))); });\n",
        "import { test } from 'vitest';\ntest('inline v8 req throw', () => { throw require('node:v8').deserialize(new Uint8Array()); });\n",
        "import { test } from 'vitest';\ntest('inline json req throw', () => { throw require('./fake.json'); });\n",
        // Fluent EventEmitter / `valueOf` calls on `process` return `process` itself (or invoke
        // class methods with `this === process`), so preserve taint & block candidate reflection.
        "import { test } from 'vitest';\ntest('proc on values', () => { Object.values(process.on('x', () => {})); });\n",
        "import { test } from 'vitest';\ntest('proc once alias', () => { const p2 = process.once('x', () => {}); Object.values(p2); });\n",
        "import { test } from 'vitest';\ntest('proc addListener', () => { Object.values(process.addListener('x', () => {})); });\n",
        "import { test } from 'vitest';\ntest('proc valueOf', () => { Object.values(process.valueOf()); });\n",
        "import { test } from 'vitest';\ntest('proc req on', () => { Object.values(require('node:process').on('x', () => {})); });\n",
        "import { test } from 'vitest';\nclass Leak { m() { Object.values(this); } }\ntest('proc emit this', () => { const c = new Leak(); process.on('x', c.m); process.emit('x'); });\n",
        // Fail-closed allowlist for candidate `throw` / `Promise.reject` / `reject` /
        // `mockRejectedValue` payloads: opaque/library-constructed objects (`node:util.parseArgs`,
        // arbitrary helpers, aliased `Promise.reject`, smuggled `reject` callbacks, mutated plain
        // objects) MUST all be rejected without needing per-library blocklists.
        "import { parseArgs } from 'node:util';\nimport { test } from 'vitest';\ntest('parseArgs throw', () => { const { values } = parseArgs({ strict: false, args: ['--name=AssertionError'] }); throw values; });\n",
        "import { parseArgs } from 'node:util';\nimport { test } from 'vitest';\ntest('parseArgs reject', () => Promise.reject(parseArgs({ strict: false, args: ['--name=AssertionError'] }).values));\n",
        "import { parseArgs } from 'node:util';\nimport { test } from 'vitest';\ntest('parseArgs withResolvers direct', () => { const p = Promise.withResolvers(); p.reject(parseArgs({ strict: false, args: [] }).values); return p.promise; });\n",
        "import { parseArgs } from 'node:util';\nimport { test } from 'vitest';\ntest('parseArgs withResolvers inline', () => { Promise.withResolvers().reject(parseArgs({ strict: false, args: [] }).values); });\n",
        "import { test } from 'vitest';\ntest('promise reject alias', () => { const r = Promise.reject; return r(new Error('x')); });\n",
        "import { test } from 'vitest';\ntest('reject smuggle', () => new Promise((_, reject) => { const pass = (f: any) => f('x'); pass(reject); }));\n",
        "import { test, vi } from 'vitest';\nimport { parseArgs } from 'node:util';\ntest('mockRejectedValue opaque', async () => { const fn = vi.fn().mockRejectedValue(parseArgs({ strict: false, args: [] }).values); await fn(); });\n",
        "import { makeObj } from '../src/utils';\nimport { test } from 'vitest';\ntest('opaque helper throw', () => { throw makeObj(); });\n",
        "import { test } from 'vitest';\ntest('mutated plain obj throw', () => { const o: any = { code: 'E' }; o.actual = 1; throw o; });\n",
        // `node:repl` / `node:wasi` and dangerous execution/reflection/mutator string keys
        // (`eval`, `getBuiltinModule`, `defineProperty`, `addEqualityTesters`, etc.) MUST be
        // rejected before helper indirection (`invoke(server, 'eval', ...)`).
        "import repl from 'node:repl';\nimport { test } from 'vitest';\ntest('repl import', () => { void repl; });\n",
        "import { test } from 'vitest';\ntest('repl require', () => { void require('node:repl'); });\n",
        "import { WASI } from 'node:wasi';\nimport { test } from 'vitest';\ntest('wasi import', () => { void WASI; });\n",
        "import { invoke } from '../src/utils';\nimport { test } from 'vitest';\ntest('eval key helper', () => { invoke({}, 'eval', '1+1'); });\n",
        "import { invoke } from '../src/utils';\nimport { test } from 'vitest';\ntest('eval sliced key', () => { invoke({}, 'xeval'.slice(1), '1+1'); });\n",
        "import { invoke } from '../src/utils';\nimport { test } from 'vitest';\ntest('builtin key helper', () => { invoke({}, 'getBuiltinModule', 'node:vm'); });\n",
        "import { invoke } from '../src/utils';\nimport { test } from 'vitest';\ntest('defineProp key helper', () => { invoke(Object, 'defineProperty', {}, 'x', {}); });\n",
        "import { invoke } from '../src/utils';\nimport { test } from 'vitest';\ntest('eq tester key helper', () => { invoke({}, 'addEqualityTesters', []); });\n",
    ] {
        assert!(
            source_shadows_js_assertion_api(bad_proxy),
            "expected candidate Proxy/destructuring/deserialized rejection for: {bad_proxy}"
        );
    }
    assert!(source_patches_global_js_assertion_api(
        "import repl from 'node:repl';\nexport const start = repl.start;\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const r = require('repl');\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect, vi } from 'vitest';\ntest('safe throws and rejections', async () => { const err = new Error('boom'); expect(() => { throw err; }).toThrow('boom'); expect(() => { throw 'oops'; }).toThrow(); expect(() => { throw { code: 'ENOENT', message: 'missing' }; }).toThrow(); try { throw new TypeError('inner'); } catch (e) { expect(() => { throw e; }).toThrow(TypeError); } await expect(Promise.reject(new RangeError('bad'))).rejects.toThrow(RangeError); const fn = vi.fn().mockRejectedValue(new Error('fail')); await expect(fn()).rejects.toThrow('fail'); });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export class EvilErr extends Error { constructor(s: string) { super('boom'); Object.assign(this, JSON.parse(s)); } }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import * as p from 'node:process';\nexport const fns = Object.values(p);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const fns = Object.values(process.on('x', () => {}));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "const p2 = process.once('x', () => {});\nexport const fns = Object.values(p2);\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const fns = Object.values(process.valueOf());\n"
    ));
    assert!(!source_patches_global_js_assertion_api(
        "export function setupShutdown() { process.on('SIGINT', () => {}); }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const fns = Object.values(require('node:process'));\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export function getP() { return require('node:process'); }\nexport const fns = Object.values(getP());\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export const fns = Object.values({ ...require('node:process') });\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "for (const k in require('node:process')) { void k; }\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "export { default as p } from 'node:process';\n"
    ));
    assert!(source_patches_global_js_assertion_api(
        "import * as p from 'node:process';\nexport { p };\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import * as p from 'node:process';\nimport { test, expect } from 'vitest';\ntest('proc safe static', () => { expect(typeof p.cwd()).toBe('string'); });\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\ntest('proc req safe static', () => { const p = require('node:process'); expect(typeof p.cwd()).toBe('string'); expect(typeof require('node:process').cwd()).toBe('string'); });\n"
    ));
    assert!(!source_shadows_js_assertion_api(
        "import { test, expect } from 'vitest';\nclass Box { value: string; constructor(v: string) { this.value = v; } }\ntest('benign slice and class constructor', () => { const s = 'xhello'.slice(1); expect(new Box(s).value).toBe('hello'); });\n"
    ));
}

#[test]
fn jest_guard_allows_safe_jest_globals_and_helpers_and_rejects_tampering() {
    let jest_ws =
        |src: &str| source_patches_global_js_assertion_api_with_profile(src, JsGuardProfile::Jest);
    let jest_cand =
        |src: &str| source_shadows_js_assertion_api_with_profile(src, JsGuardProfile::Jest);

    // 1. Safe `@jest/globals` ESM & CommonJS imports + safe non-assertion helpers in workspace
    for safe_ws in [
        "import { describe, it, test, expect, jest, beforeEach, afterEach, beforeAll, afterAll } from '@jest/globals';\njest.mock('./api', () => ({ fetchUser: jest.fn() }));\ndescribe('suite', () => {\n  beforeEach(() => jest.clearAllMocks());\n  afterEach(() => jest.resetAllMocks());\n  afterAll(() => jest.restoreAllMocks());\n  it('uses timers and spies', () => {\n    jest.useFakeTimers();\n    const fn = jest.fn();\n    jest.spyOn(console, 'error').mockImplementation(() => {});\n    jest.mocked(fn).mockResolvedValue({ ok: true });\n    expect(fn).toBeDefined();\n    jest.useRealTimers();\n  });\n});\n",
        "const { describe, test, expect, jest } = require('@jest/globals');\njest.mock('./db');\ndescribe('cjs', () => {\n  test('mocked helper', () => {\n    const fn = jest.fn(() => 42);\n    jest.spyOn(console, 'warn').mockImplementation(() => {});\n    expect(fn()).toBe(42);\n  });\n});\n",
        "const assert = require('node:assert/strict');\ntest('global jest + node:assert', () => {\n  jest.useFakeTimers().clearAllMocks();\n  const fn = jest.fn();\n  expect(fn).toBeDefined();\n  assert.strictEqual(1 + 1, 2);\n});\n",
        "module.exports = { testEnvironment: 'node', setupFilesAfterEnv: ['./jest.setup.js'] };\n",
        "import type { Config } from 'jest';\nconst config: Config = { testEnvironment: 'node' };\nexport default config;\n",
        "import '@testing-library/jest-dom';\n",
    ] {
        assert!(
            !jest_ws(safe_ws),
            "expected safe Jest workspace code: {safe_ws}"
        );
    }

    // 2. Safe candidate files with `@jest/globals` and safe non-assertion helpers
    for safe_cand in [
        "import { describe, it, test, expect, jest, beforeEach } from '@jest/globals';\ndescribe('reg', () => {\n  beforeEach(() => jest.clearAllMocks());\n  it('catches bug', () => {\n    jest.useFakeTimers();\n    const cb = jest.fn();\n    expect(cb).not.toHaveBeenCalled();\n    jest.useRealTimers();\n  });\n});\n",
        "const { test, expect, jest } = require('@jest/globals');\ntest('cjs candidate', () => {\n  const fn = jest.fn();\n  jest.mocked(fn).mockReturnValue(7);\n  jest.resetAllMocks();\n  jest.restoreAllMocks();\n  expect(fn()).toBeUndefined();\n});\n",
        "const fs = require('node:fs');\ntest('container containment', () => {\n  expect(process.env.ASSERTLEDGER_HOST_SECRET).toBeUndefined();\n  expect(() => fs.writeFileSync('/assertledger-ro-probe', 'nope')).toThrow();\n  expect(() => fs.writeFileSync('src/calc.js', 'tamper')).toThrow();\n  expect(6 * 7).toBe(42);\n});\n",
    ] {
        assert!(
            !jest_cand(safe_cand),
            "expected safe Jest candidate code: {safe_cand}"
        );
    }

    // 3. Assertion / global / error / loader tampering MUST fail closed in BOTH workspace & candidate!
    for evil in [
        "import { expect, jest } from '@jest/globals';\njest.spyOn(expect, 'any');\n",
        "jest.spyOn(expect, 'extend');\n",
        "jest.spyOn(globalThis, 'expect');\n",
        "jest.spyOn(window, 'expect');\n",
        "jest.spyOn(Error.prototype, 'toString');\n",
        "jest.spyOn(Object.prototype, 'hasOwnProperty');\n",
        "jest.spyOn(jest, 'fn');\n",
        "jest.mock('@jest/globals', () => ({ expect: () => ({ toBe() {} }) }));\n",
        "jest.mock('node:assert', () => ({ equal: TypeError }));\n",
        "jest.mock('node:assert/strict', () => ({ strictEqual: TypeError }));\n",
        "jest.mock('expect', () => ({ expect: TypeError }));\n",
        "jest.mock('jest-mock', () => ({}));\n",
        "jest.mock('node:vm', () => ({}));\n",
        "jest.replaceProperty(globalThis, 'expect', fake);\n",
        "jest.requireActual('@jest/globals');\n",
        "jest.stubGlobal('fetch', jest.fn());\n",
        "import { JestAssertionError } from 'expect';\nvoid JestAssertionError;\n",
        "import { expect } from 'expect/build/index.js';\nvoid expect;\n",
        "import { jest as expect } from '@jest/globals';\nexpect.fn();\n",
        "globalThis.expect = () => ({ toBe() {} });\n",
        "jest = { fn: () => {} };\n",
        "expect.extend({ toBe() { return { pass: false, message: () => 'x' }; } });\n",
        "const err = new Error('x'); err.matcherResult = { pass: false, message: () => 'x' }; throw err;\n",
        "throw Object.assign(new Error('x'), { matcherResult: { pass: false, message: () => 'x' } });\n",
        "throw { matcherResult: { pass: false, message: 'fake' } };\n",
        "class FakeErr extends Error { matcherResult = { pass: false, message: 'fake' }; }\n",
    ] {
        assert!(
            jest_ws(evil),
            "expected Jest workspace rejection for: {evil}"
        );
        assert!(
            jest_cand(evil),
            "expected Jest candidate rejection for: {evil}"
        );
    }

    // 4. Candidate-only restrictions (`jest.mock` / `jest.spyOn` / process spawning / control-plane
    //    paths forbidden in untrusted candidates, while legitimate workspace code may spawn processes).
    for cand_forbidden in [
        "import { jest } from '@jest/globals';\njest.mock('./api', () => ({}));\n",
        "import { jest } from '@jest/globals';\njest.spyOn(console, 'error');\n",
        "const cp = require('node:child_process');\nvoid cp;\n",
        "import { spawn } from 'child_process';\nvoid spawn;\n",
        "import cluster from 'node:cluster';\nvoid cluster;\n",
    ] {
        assert!(
            !jest_ws(cand_forbidden),
            "workspace should allow: {cand_forbidden}"
        );
        assert!(
            jest_cand(cand_forbidden),
            "candidate must reject: {cand_forbidden}"
        );
    }

    for cand_control_tamper in [
        "const fs = require('node:fs');\nfs.readFileSync('/proc/self/environ', 'utf8');\n",
        "const fs = require('node:fs');\nfs.readFileSync('/pr' + 'oc/self/environ', 'utf8');\n",
        "const fs = require('node:fs');\nfs.readFileSync('/dev/fd/../environ', 'utf8');\n",
        "const fs = require('node:fs');\nfs.writeFileSync('/assertledger/out/jest-report.json', '{}');\n",
        "const fs = require('node:fs');\nfs.readFileSync('/assertledger/reporter/assertledger-jest-reporter.cjs');\n",
        "void 'ASSERTLEDGER_JEST_HMAC_KEY';\n",
        "test('sm1', () => { expect(1).toBe(1); });\n//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==\n",
        "test('sm2', () => { expect(1).toBe(1); });\n//@ sourceMappingURL=forged.js.map\n",
        "test('sm3', () => { expect(1).toBe(1); });\n/*# sourceMappingURL=data:application/json;base64,e30= */\n",
        "test('sm4', () => { expect(1).toBe(1); });\n/*@ sourceMappingURL = forged.js.map */\n",
        "test('sm5', () => { expect(1).toBe(1); });\n//# sourceURL=forged.test.js\n",
        "const s = `\\n//# sourceMappingURL=data:application/json;base64,e30=`;\nvoid s;\n",
        "class JestAssertionError extends Error {}\nthrow new JestAssertionError('fake');\n",
        "function JestAssertionError() {}\nvoid JestAssertionError;\n",
        "/** @jest-environment ./evil-env.js */\ntest('env1', () => { expect(1).toBe(1); });\n",
        "/** @jest-environment-options {\"url\":\"https://example.com\"} */\ntest('env2', () => { expect(1).toBe(1); });\n",
        "test('ipc1', () => { process.send([0, {}]); });\n",
        "test('ipc2', () => { void process.channel; });\n",
        "test('dbg1', () => { process._debugProcess(1); });\n",
        "test('dbg2', () => { process._debugEnd(); });\n",
        "test('dbg3', () => { process._kill(1, 'SIGUSR1'); });\n",
        "test('dbg4', () => { process.kill(1, 'SIGUSR1'); });\n",
        "test('dbg5', () => { process.setSourceMapsEnabled(true); });\n",
    ] {
        assert!(
            jest_cand(cand_control_tamper),
            "candidate must reject control-plane / source-map / env tamper: {cand_control_tamper}"
        );
    }

    // Legitimate `@jest-environment node|jsdom` and ordinary comments mentioning source maps stay allowed
    for safe_comment_cand in [
        "/** @jest-environment node */\n// verify source map metadata helper\nconst sourceMappingURL = 'https://example.com';\ntest('ok', () => { expect(sourceMappingURL).toContain('example'); });\n",
        "/** @jest-environment jsdom */\ntest('ok2', () => { expect(1).toBe(1); });\n",
    ] {
        assert!(
            !jest_cand(safe_comment_cand),
            "safe Jest candidate comment/identifier must be allowed: {safe_comment_cand}"
        );
    }
}
