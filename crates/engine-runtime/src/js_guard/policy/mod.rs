//! Oxc AST + semantic security policy for JS/TS workspace & candidate files.
//!
//! Enforces AssertLedger's fail-closed anti-tampering invariants while preserving
//! legitimate real-world TypeScript, JavaScript, JSX/TSX, and Vitest (or future Jest)
//! patterns using exact lexical scopes and symbol resolution from `oxc_semantic`.

mod audit_nodes;
mod binding_resolution;
mod constants;
mod declarations;
mod dom_taint;
mod error_opaque;
mod key_folding;
mod key_synthesis;
mod symbol_audit;
mod test_context;
mod vi_helpers;

use std::collections::{HashMap, HashSet};
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::Expression;
use oxc_semantic::{AstNodes, NodeId, Scoping, SemanticBuilder, SymbolId};

pub(crate) use constants::{CHAI_TERMINAL_ASSERTION_GETTERS, EXPECT_CHAIN_MODIFIERS};
use constants::{
    TestRegistrarKind, expr_is_string_concat_or_interp, is_global_object_name, is_svelte_rune_path,
    is_vue_macro_path, static_property_key_name,
};

use super::JsGuardProfile;
use super::parse::{parse_js_ts, span_has_backslash, static_string_literal, unwrap_parens};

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

fn with_policy_ctx<T>(
    source: &str,
    path: Option<&Path>,
    is_candidate: bool,
    profile: JsGuardProfile,
    run: impl FnOnce(&mut PolicyCtx<'_>) -> T,
) -> Option<T> {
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
        is_candidate,
        profile,
    );
    Some(run(&mut ctx))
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
    with_policy_ctx(source, path, false, profile, |ctx| {
        ctx.run();
        FileGuardSummary {
            rejected: ctx.rejected,
            stubbed_globals: std::mem::take(&mut ctx.stubbed_globals)
                .into_iter()
                .collect(),
            global_spies: std::mem::take(&mut ctx.global_spies).into_iter().collect(),
            uses_asymmetric_protected_ctor: ctx.uses_asymmetric_protected_ctor,
        }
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
    with_policy_ctx(source, path, is_candidate, profile, |ctx| {
        ctx.uses_asymmetric_protected_ctor = force_asymmetric_taint;
        ctx.run();
        FileGuardSummary {
            rejected: ctx.rejected,
            stubbed_globals: std::mem::take(&mut ctx.stubbed_globals)
                .into_iter()
                .collect(),
            global_spies: std::mem::take(&mut ctx.global_spies).into_iter().collect(),
            uses_asymmetric_protected_ctor: ctx.uses_asymmetric_protected_ctor,
        }
    })
    .unwrap_or(FileGuardSummary {
        rejected: true,
        ..Default::default()
    })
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
    with_policy_ctx(source, path, is_candidate, profile, |ctx| {
        ctx.collect_declarations();
        if ctx.rejected || ctx.has_escaped_identifier_or_prototype_escape() {
            return true;
        }
        stubbed_globals
            .iter()
            .any(|stub_name| ctx.violates_stubbed_global(stub_name, is_candidate))
    })
    .unwrap_or(true)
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
    with_policy_ctx(source, path, is_candidate, profile, |ctx| {
        ctx.collect_declarations();
        if ctx.rejected || ctx.has_escaped_identifier() {
            return true;
        }
        if is_candidate && ctx.has_prototype_escape() {
            return true;
        }
        global_spies.iter().any(|prop| ctx.leaks_global_spy(prop))
    })
    .unwrap_or(true)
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

        // Check JSX compiler pragmas (`@jsx`, `@jsxFrag`, `@jsxImportSource`), candidate
        // source-map directives (`sourceMappingURL`, `sourceURL`), and custom Jest
        // docblock `@jest-environment` pragmas.
        if self.has_dangerous_jsx_pragma() || self.has_dangerous_source_map_or_env_directive() {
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
}
