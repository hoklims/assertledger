use super::rust_lex::{
    RustAssertionMacroKind, rust_source_defines_trait_impl, source_site_assertion_macro_kind,
};
use super::targets::target_and_file_module_prefix;
use super::workspace_facts::{
    PreRunCargoWorkspaceFacts, collect_pre_run_cargo_workspace_facts,
    live_cargo_lock_max_count_for_crate,
};
use super::{CargoTargetKind, normalize_ws_rel_key};
use std::collections::HashSet;
use std::path::Path;

/// Parses a Rust libtest panic header line:
/// `thread '<name>' panicked at <file>:<line>:<col>:`
/// or `thread '<name>' (<tid>) panicked at <file>:<line>:<col>:`
/// returning `(thread_name, panic_file_path, line_1based, col_1based)`.
fn parse_panic_header_line(line: &str) -> Option<(&str, &str, usize, usize)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("thread '")?;
    let (thread_name, after_name) = rest.split_once('\'')?;
    let after_panicked = if let Some(loc) = after_name.strip_prefix(" panicked at ") {
        loc
    } else {
        let tid_rest = after_name.strip_prefix(" (")?;
        let (tid, loc) = tid_rest.split_once(") panicked at ")?;
        if tid.is_empty() || !tid.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        loc
    };
    let loc = after_panicked.strip_suffix(':')?;
    let (before_col, col_str) = loc.rsplit_once(':')?;
    let (file_part, line_str) = before_col.rsplit_once(':')?;
    if file_part.is_empty() {
        return None;
    }
    let line_num: usize = line_str.parse().ok()?;
    let col_num: usize = col_str.parse().ok()?;
    if line_num == 0 || col_num == 0 {
        return None;
    }
    Some((thread_name, file_part, line_num, col_num))
}

fn find_matching_candidate_source<'a>(
    panic_file: &str,
    cand_sources: &'a [(String, String)],
    manifest_dir: Option<&str>,
) -> Option<(&'a str, &'a str)> {
    let norm_panic = panic_file.replace('\\', "/");
    let norm_panic = norm_panic.trim_start_matches("./");
    let panic_cmp = if cfg!(windows) {
        norm_panic.to_ascii_lowercase()
    } else {
        norm_panic.to_string()
    };
    let prefixed_panic_cmp = manifest_dir.and_then(|dir| {
        if Path::new(panic_file).is_absolute() {
            return None;
        }
        let dir_norm = dir.replace('\\', "/");
        let dir_norm = dir_norm.trim_matches('/');
        if dir_norm.is_empty() {
            return None;
        }
        let dir_cmp = if cfg!(windows) {
            dir_norm.to_ascii_lowercase()
        } else {
            dir_norm.to_string()
        };
        if panic_cmp.starts_with(&format!("{dir_cmp}/")) {
            None
        } else {
            Some(format!("{dir_cmp}/{panic_cmp}"))
        }
    });
    cand_sources.iter().find_map(|(cand_path, content)| {
        let norm_cand = cand_path.replace('\\', "/");
        let norm_cand = norm_cand.trim_start_matches("./");
        let cand_cmp = if cfg!(windows) {
            norm_cand.to_ascii_lowercase()
        } else {
            norm_cand.to_string()
        };
        if panic_cmp == cand_cmp || prefixed_panic_cmp.as_deref() == Some(cand_cmp.as_str()) {
            Some((cand_path.as_str(), content.as_str()))
        } else {
            None
        }
    })
}

fn parse_backtrace_frame_symbol(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let (idx_part, rest) = trimmed.split_once(": ")?;
    if idx_part.is_empty() || !idx_part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let rest = rest.trim();
    if let Some((_, sym)) = rest.split_once(" - ")
        && rest.starts_with("0x")
    {
        return Some(sym.trim());
    }
    Some(rest)
}

fn parse_backtrace_at_location(line: &str) -> Option<(&str, usize)> {
    let trimmed = line.trim();
    let loc = trimmed.strip_prefix("at ")?.trim();
    let (before_last, last) = loc.rsplit_once(':')?;
    let last_num = last.parse::<usize>().ok()?;
    if let Some((before_prev, prev)) = before_last.rsplit_once(':')
        && let Ok(line_num) = prev.parse::<usize>()
        && !before_prev.is_empty()
    {
        return Some((before_prev, line_num));
    }
    if before_last.is_empty() {
        return None;
    }
    Some((before_last, last_num))
}

fn is_rust_panic_runtime_frame(sym: &str) -> bool {
    sym.contains("std::panicking::")
        || sym.contains("core::panicking::")
        || sym.contains("std::backtrace")
        || sym.contains("backtrace_rs::")
        || sym.contains("std::sys::backtrace")
        || sym.contains("std::sys_common::backtrace")
        || sym.contains("rust_begin_unwind")
        || sym.contains("__rust_begin_short_backtrace")
}

fn is_rust_stdlib_crate_name(name: &str) -> bool {
    matches!(name, "core" | "std" | "alloc" | "proc_macro")
}

fn strip_rust_type_qualifiers(fragment: &str) -> &str {
    let mut head = fragment.trim();
    loop {
        if let Some(rest) = head.strip_prefix('&') {
            head = rest.trim_start();
            continue;
        }
        if let Some(rest) = head.strip_prefix('\'') {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            head = rest.get(end..).unwrap_or("").trim_start();
            continue;
        }
        if let Some(rest) = head
            .strip_prefix("mut ")
            .or_else(|| head.strip_prefix("*const "))
            .or_else(|| head.strip_prefix("*mut "))
            .or_else(|| head.strip_prefix("dyn "))
        {
            head = rest.trim_start();
            continue;
        }
        break;
    }
    head
}

fn merge_unique_crate<'a>(found: &mut Option<&'a str>, candidate: &'a str) -> Result<(), ()> {
    match *found {
        None => {
            *found = Some(candidate);
            Ok(())
        }
        Some(prev) if prev == candidate => Ok(()),
        Some(_) => Err(()),
    }
}

fn extract_unique_non_std_crate_in_generic_args(inner: &str) -> Result<Option<&str>, ()> {
    let mut found: Option<&str> = None;
    let mut depth = 0usize;
    let mut arg_start = 0usize;
    let ib = inner.as_bytes();
    for (pos, &b) in ib.iter().enumerate() {
        match b {
            b'<' | b'(' | b'[' => depth += 1,
            b'>' if pos > 0 && ib.get(pos - 1) == Some(&b'-') => {}
            b'>' | b')' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                if let Some(arg) = inner.get(arg_start..pos)
                    && let Some(c) = extract_unique_non_std_crate_in_type(arg)?
                {
                    merge_unique_crate(&mut found, c)?;
                }
                arg_start = pos + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = inner.get(arg_start..)
        && let Some(c) = extract_unique_non_std_crate_in_type(tail)?
    {
        merge_unique_crate(&mut found, c)?;
    }
    Ok(found)
}

/// Extracts the owning crate identifier of a Rust type or trait path fragment from a backtrace
/// symbol:
/// - If the stripped head type/trait itself starts with a non-stdlib crate path
///   (`member::Wrapper<external::Item>`, `&mut member::Wrapper<external::Item>`,
///   `external::Check<other::Arg>`), that head crate is unambiguously the owning crate
///   (generic arguments inside `<...>` do NOT make ownership ambiguous, because only stdlib
///   types are `#[fundamental]`).
/// - Otherwise (stdlib container/fundamental/tuple/slice/fn/primitive such as
///   `alloc::vec::Vec<u32>`, `alloc::boxed::Box<member::Wrapper<external::Item>>`,
///   `core::fmt::Display`, `(member::A, u32)`), inspects inner type arguments and returns:
///   - `Ok(Some(c))` when every non-stdlib crate found is `c`,
///   - `Ok(None)` when only primitives or stdlib crates (`core`/`std`/`alloc`/`proc_macro`) appear,
///   - `Err(())` when two or more distinct non-stdlib crates appear (fail-closed ambiguity).
fn extract_unique_non_std_crate_in_type(fragment: &str) -> Result<Option<&str>, ()> {
    let head = strip_rust_type_qualifiers(fragment);
    let head_bytes = head.as_bytes();
    if let Some(&first) = head_bytes.first()
        && (first.is_ascii_alphabetic() || first == b'_')
    {
        let mut end = 1usize;
        while head_bytes
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            end += 1;
        }
        if head_bytes.get(end..end + 2) == Some(b"::")
            && let Some(leading_crate) = head.get(..end)
        {
            if !is_rust_stdlib_crate_name(leading_crate) {
                return Ok(Some(leading_crate));
            }
            if let Some((_, after_lt)) = head.split_once('<')
                && let Some(inner) = after_lt.strip_suffix('>')
            {
                return extract_unique_non_std_crate_in_generic_args(inner);
            }
        }
    }

    let bytes = head.as_bytes();
    let mut found: Option<&str> = None;
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while bytes
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                i += 1;
            }
            let preceded_by_colon = start > 0 && bytes.get(start - 1) == Some(&b':');
            let followed_by_path_sep = bytes.get(i..i + 2) == Some(b"::");
            if !preceded_by_colon
                && followed_by_path_sep
                && let Some(ident) = head.get(start..i)
                && !is_rust_stdlib_crate_name(ident)
            {
                merge_unique_crate(&mut found, ident)?;
            }
        } else {
            i += 1;
        }
    }
    Ok(found)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BacktraceSymbolCrate<'a> {
    Single(&'a str),
    QualifiedTraitImpl {
        self_crate: &'a str,
        trait_crate: &'a str,
        self_leaf: Option<&'a str>,
        trait_leaf: Option<&'a str>,
        method_leaf: Option<&'a str>,
    },
}

fn extract_rust_path_leaf_ident(path: &str) -> Option<&str> {
    let s = strip_rust_type_qualifiers(path);
    let mut depth = 0usize;
    let mut top_lt = None;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'<' => {
                if depth == 0 {
                    top_lt = Some(idx);
                    break;
                }
                depth += 1;
            }
            b'>' if idx > 0 && bytes.get(idx - 1) == Some(&b'-') => {}
            b'>' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let head = match top_lt {
        Some(pos) => s.get(..pos)?.trim(),
        None => s.trim(),
    };
    let leaf = head.rsplit("::").next()?.trim();
    if leaf.is_empty() || !leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        None
    } else {
        Some(leaf)
    }
}

/// Extracts the owning local Rust crate identifier(s) from a backtrace frame symbol:
/// - Plain paths: `avatar_core::avatar::check::h123` -> `Single("avatar_core")`,
/// - Qualified trait impls:
///   - `<u32 as traitprobe::Check>::check` -> `Single("traitprobe")`,
///   - `<alloc::vec::Vec<u32> as traitprobe::Check>::check` -> `Single("traitprobe")`,
///   - `<my_crate::Foo as core::fmt::Display>::fmt` -> `Single("my_crate")`,
///   - `<my_crate::Foo as my_crate::Check>::check` -> `Single("my_crate")`,
///   - `<member::Local as external::Check>::check` -> `QualifiedTraitImpl { ... }`
///     (disambiguated against Cargo's resolved dependency DAG and candidate source).
fn extract_backtrace_symbol_crates(sym: &str) -> Option<BacktraceSymbolCrate<'_>> {
    let s = sym.trim();
    if let Some(after_lt) = s.strip_prefix('<') {
        let mut depth = 1usize;
        let mut close_gt = None;
        let mut top_as_pos = None;
        let bytes = after_lt.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'<' | b'(' | b'[' => depth += 1,
                b'>' if i > 0 && bytes.get(i - 1) == Some(&b'-') => {}
                b'>' | b')' | b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && b == b'>' {
                        close_gt = Some(i);
                        break;
                    }
                }
                b' ' if depth == 1
                    && top_as_pos.is_none()
                    && after_lt.get(i..).is_some_and(|r| r.starts_with(" as ")) =>
                {
                    top_as_pos = Some(i);
                }
                _ => {}
            }
        }
        let close_gt = close_gt?;
        let inner = after_lt.get(..close_gt)?;
        let method_leaf = after_lt
            .get(close_gt + 1..)?
            .strip_prefix("::")
            .and_then(|rest| rest.split("::").next())
            .map(str::trim)
            .filter(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        if let Some(as_pos) = top_as_pos {
            let self_ty = inner.get(..as_pos)?.trim();
            let trait_path = inner.get(as_pos + 4..)?.trim();
            let self_crate = extract_unique_non_std_crate_in_type(self_ty).ok()?;
            let trait_crate = extract_unique_non_std_crate_in_type(trait_path).ok()?;
            return match (self_crate, trait_crate) {
                (Some(c1), Some(c2)) if c1 == c2 => Some(BacktraceSymbolCrate::Single(c1)),
                (Some(c1), Some(c2)) => Some(BacktraceSymbolCrate::QualifiedTraitImpl {
                    self_crate: c1,
                    trait_crate: c2,
                    self_leaf: extract_rust_path_leaf_ident(self_ty),
                    trait_leaf: extract_rust_path_leaf_ident(trait_path),
                    method_leaf,
                }),
                (Some(c), None) | (None, Some(c)) => Some(BacktraceSymbolCrate::Single(c)),
                (None, None) => None,
            };
        }
        return extract_unique_non_std_crate_in_type(inner)
            .ok()?
            .map(BacktraceSymbolCrate::Single);
    }
    let (crate_seg, _) = s.split_once("::")?;
    let crate_seg = crate_seg.trim();
    if crate_seg.is_empty()
        || !crate_seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        None
    } else {
        Some(BacktraceSymbolCrate::Single(crate_seg))
    }
}

#[cfg(test)]
pub(super) fn extract_backtrace_symbol_crate(sym: &str) -> Option<&str> {
    match extract_backtrace_symbol_crates(sym) {
        Some(BacktraceSymbolCrate::Single(c)) => Some(c),
        _ => None,
    }
}

fn resolve_owned_symbol_crate<'a>(
    ws: &Path,
    cand_path: &str,
    manifest_rel: &str,
    expected_crates: &HashSet<String>,
    sym_crates: &'a BacktraceSymbolCrate<'a>,
    facts: &PreRunCargoWorkspaceFacts,
) -> Option<&'a str> {
    match sym_crates {
        BacktraceSymbolCrate::Single(c) => expected_crates.contains(*c).then_some(*c),
        BacktraceSymbolCrate::QualifiedTraitImpl {
            self_crate,
            trait_crate,
            self_leaf,
            trait_leaf,
            method_leaf,
        } => {
            if !facts.metadata_verified {
                return None;
            }
            let reachable_deps = facts.reachable_dep_linkable_crates.get(manifest_rel)?;
            let reverse_dep_crates = facts.dep_crates_depending_on_pkg.get(manifest_rel)?;
            let (cand_crate, other_crate, cand_is_self) = if expected_crates.contains(*self_crate)
                && !expected_crates.contains(*trait_crate)
            {
                (*self_crate, *trait_crate, true)
            } else if expected_crates.contains(*trait_crate)
                && !expected_crates.contains(*self_crate)
            {
                (*trait_crate, *self_crate, false)
            } else {
                return None;
            };
            if reachable_deps.contains(cand_crate)
                || !reachable_deps.contains(other_crate)
                || reverse_dep_crates.contains(other_crate)
            {
                return None;
            }
            if cand_is_self {
                let (Some(sl), Some(tl), Some(ml)) = (self_leaf, trait_leaf, method_leaf) else {
                    return None;
                };
                let cand_src = std::fs::read_to_string(ws.join(cand_path)).ok()?;
                if !rust_source_defines_trait_impl(&cand_src, tl, sl, ml) {
                    return None;
                }
            }
            Some(cand_crate)
        }
    }
}

fn relative_match_is_unambiguous(
    ws: &Path,
    cand_path: &str,
    manifest_path: &Path,
    pkg_rel_raw: &str,
    sym_crates: &BacktraceSymbolCrate<'_>,
    facts: &PreRunCargoWorkspaceFacts,
) -> bool {
    if facts.scan_truncated
        || ((facts.require_metadata || facts.has_non_local_dep || facts.has_external_path_dep)
            && !facts.metadata_verified)
    {
        return false;
    }
    if facts
        .pre_existing_rs_rel_paths
        .contains(&normalize_ws_rel_key(pkg_rel_raw))
        || std::fs::symlink_metadata(ws.join(pkg_rel_raw)).is_ok()
    {
        return false;
    }
    let Ok(manifest_rel_path) = manifest_path.strip_prefix(ws) else {
        return false;
    };
    let manifest_rel = normalize_ws_rel_key(&manifest_rel_path.to_string_lossy());
    let Some(manifest_info) = facts.manifests.get(&manifest_rel) else {
        return false;
    };
    if manifest_info.declared_crates.is_empty() {
        return false;
    }
    let mut expected_crates = manifest_info.declared_crates.clone();
    if let Some((CargoTargetKind::Integration(stem) | CargoTargetKind::Bin(stem), _)) =
        target_and_file_module_prefix(cand_path)
    {
        expected_crates.insert(stem.replace('-', "_"));
    }
    let Some(sym_crate) = resolve_owned_symbol_crate(
        ws,
        cand_path,
        &manifest_rel,
        &expected_crates,
        sym_crates,
        facts,
    ) else {
        return false;
    };
    if let Some(reachable_deps) = facts.reachable_dep_linkable_crates.get(&manifest_rel) {
        if reachable_deps.contains(sym_crate) {
            return false;
        }
    } else {
        if let Some(owners) = facts.crate_name_owners.get(sym_crate)
            && owners.iter().any(|owner| owner != &manifest_rel)
        {
            return false;
        }
        if manifest_info.dependency_crates.contains(sym_crate) {
            return false;
        }
    }
    if facts.metadata_verified {
        return true;
    }
    let max_allowed_lock = if manifest_info.package_name.as_deref() == Some(sym_crate) {
        1
    } else {
        0
    };
    let pre_lock = facts
        .cargo_lock_max_counts
        .get(sym_crate)
        .copied()
        .unwrap_or(0);
    let live_lock = live_cargo_lock_max_count_for_crate(ws, sym_crate);
    pre_lock.max(live_lock) <= max_allowed_lock
}

#[derive(Clone, Copy)]
pub(super) struct BacktraceWorkspaceContext<'a> {
    pub(super) disk_workspace: Option<&'a Path>,
    pub(super) report_workspace: Option<&'a Path>,
    pub(super) manifest_dir: Option<&'a str>,
    pub(super) pre_run_facts: Option<&'a PreRunCargoWorkspaceFacts>,
}

/// Verifies that backtrace frame location `at_file` (with frame symbol `sym`) resolves to the exact
/// canonical candidate file `cand_path` (repository-root-relative, e.g.
/// `core/src/__assertledger_inline_cand_avatar.rs`).
///
/// Exact repository-relative and workspace-absolute matches are unambiguous. Any manifest-relative
/// or package-relative fallback (`./src/...` stripped from `core/src/...`) additionally requires:
/// 1. No colliding file at `<workspace>/<relative_path>` EITHER before execution (pre-run snapshot,
///    defeating post-compile runtime deletion) OR on live disk,
/// 2. The candidate's own `Cargo.toml` was parsed into a non-empty set of declared crate/target
///    identities (fail-closed on unparseable manifests), and
/// 3. The backtrace frame's leading crate symbol matches a crate/target declared by the candidate's
///    own `Cargo.toml` AND is globally unique across workspace manifests, the candidate's declared
///    dependencies, and any `Cargo.lock` entries (preventing a dependency frame sharing the same
///    crate name from ever being credited to the candidate package).
#[cfg(test)]
pub(super) fn backtrace_file_matches_panic_file(
    at_file: &str,
    cand_path: &str,
    sym: Option<&str>,
    workspace: Option<&Path>,
    manifest_dir: Option<&str>,
    pre_run_facts: Option<&PreRunCargoWorkspaceFacts>,
) -> bool {
    backtrace_file_matches_panic_file_in_ctx(
        at_file,
        cand_path,
        sym,
        &BacktraceWorkspaceContext {
            disk_workspace: workspace,
            report_workspace: workspace,
            manifest_dir,
            pre_run_facts,
        },
    )
}

#[cfg(test)]
pub(super) fn backtrace_file_matches_panic_file_with_roots(
    at_file: &str,
    cand_path: &str,
    sym: Option<&str>,
    disk_workspace: Option<&Path>,
    report_workspace: Option<&Path>,
    manifest_dir: Option<&str>,
    pre_run_facts: Option<&PreRunCargoWorkspaceFacts>,
) -> bool {
    backtrace_file_matches_panic_file_in_ctx(
        at_file,
        cand_path,
        sym,
        &BacktraceWorkspaceContext {
            disk_workspace,
            report_workspace,
            manifest_dir,
            pre_run_facts,
        },
    )
}

fn backtrace_file_matches_panic_file_in_ctx(
    at_file: &str,
    cand_path: &str,
    sym: Option<&str>,
    ctx: &BacktraceWorkspaceContext<'_>,
) -> bool {
    let at_norm = normalize_ws_rel_key(at_file);
    let cand_norm = normalize_ws_rel_key(cand_path);
    if at_norm == cand_norm {
        return true;
    }
    if let Some(ws) = ctx.report_workspace {
        let ws_str = ws.to_string_lossy().replace('\\', "/");
        let ws_trimmed = ws_str.trim_end_matches('/');
        let ws_cmp = if cfg!(windows) {
            ws_trimmed.to_ascii_lowercase()
        } else {
            ws_trimmed.to_string()
        };
        if at_norm == format!("{ws_cmp}/{cand_norm}") {
            return true;
        }
    }

    let Some(ws) = ctx.disk_workspace else {
        return false;
    };
    let Some(sym_crates) = sym.and_then(extract_backtrace_symbol_crates) else {
        return false;
    };
    let owned_facts;
    let facts = match ctx.pre_run_facts {
        Some(f) => f,
        None => {
            owned_facts = collect_pre_run_cargo_workspace_facts(ws);
            &owned_facts
        }
    };

    if let Some(d_raw) = ctx.manifest_dir {
        let d_clean = d_raw.replace('\\', "/");
        let d_clean = d_clean.trim_matches('/');
        if !d_clean.is_empty() {
            let d_prefix = format!("{}/", normalize_ws_rel_key(d_clean));
            let cand_rel_norm = cand_path.replace('\\', "/");
            let cand_rel_norm = cand_rel_norm.trim_start_matches("./");
            if let Some(manifest_rel_cand) = cand_norm.strip_prefix(&d_prefix)
                && at_norm == manifest_rel_cand
            {
                let raw_rel = cand_rel_norm
                    .get(d_prefix.len()..)
                    .unwrap_or(manifest_rel_cand);
                let manifest_path = ws.join(d_clean).join("Cargo.toml");
                if std::fs::symlink_metadata(&manifest_path)
                    .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                    && relative_match_is_unambiguous(
                        ws,
                        cand_path,
                        &manifest_path,
                        raw_rel,
                        &sym_crates,
                        facts,
                    )
                {
                    return true;
                }
            }
        }
    }

    let cand_rel = cand_path.replace('\\', "/");
    let cand_rel = cand_rel.trim_start_matches("./");
    let full_cand = ws.join(cand_rel);
    let mut cur = full_cand.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(ws) || dir == ws {
            break;
        }
        let manifest = dir.join("Cargo.toml");
        if std::fs::symlink_metadata(&manifest)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            if let Ok(pkg_rel) = full_cand.strip_prefix(dir) {
                let pkg_rel_str = pkg_rel.to_string_lossy().replace('\\', "/");
                let pkg_rel_norm = normalize_ws_rel_key(&pkg_rel_str);
                if at_norm == pkg_rel_norm
                    && relative_match_is_unambiguous(
                        ws,
                        cand_path,
                        &manifest,
                        &pkg_rel_str,
                        &sym_crates,
                        facts,
                    )
                {
                    return true;
                }
            }
            break;
        }
        cur = dir.parent();
    }
    false
}

/// Verifies Rust's `RUST_BACKTRACE=1` section appended after the panic header to defeat
/// caller-forwarded `#[track_caller]` panics (e.g. inside `PartialEq::eq` or production helpers):
/// - Requires exactly ONE `stack backtrace:` section after `header_idx` (prevents payload spoofing).
/// - For `EqualityAssert` (`assert_eq!`/`assert_ne!`), requires `core::panicking::assert_failed`
///   among the panicking runtime frames before the first user frame.
/// - Requires the VERY FIRST non-panic-runtime frame to report exact `(file, line)` matching the
///   panic header's `(panic_file, line_num)`.
fn verify_rust_panic_backtrace(
    lines: &[&str],
    header_idx: usize,
    panic_file: &str,
    line_num: usize,
    macro_kind: RustAssertionMacroKind,
    ctx: &BacktraceWorkspaceContext<'_>,
) -> bool {
    let Some(after_header) = lines.get(header_idx + 1..) else {
        return false;
    };
    let bt_indices: Vec<usize> = after_header
        .iter()
        .enumerate()
        .filter_map(|(i, l)| (l.trim() == "stack backtrace:").then_some(i))
        .collect();
    let [bt_idx] = bt_indices.as_slice() else {
        return false;
    };
    let Some(bt_lines) = after_header.get(bt_idx + 1..) else {
        return false;
    };
    let mut frames: Vec<(&str, Option<(&str, usize)>)> = Vec::new();
    let mut i = 0usize;
    while let Some(&bt_line) = bt_lines.get(i) {
        let trimmed = bt_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("note:") {
            break;
        }
        if let Some(sym) = parse_backtrace_frame_symbol(bt_line) {
            let mut loc = None;
            if let Some(&next_line) = bt_lines.get(i + 1)
                && let Some(parsed_loc) = parse_backtrace_at_location(next_line)
            {
                loc = Some(parsed_loc);
                i += 1;
            }
            frames.push((sym, loc));
        }
        i += 1;
    }
    if frames.is_empty() {
        return false;
    }

    let mut saw_assert_failed = false;
    for (sym, loc) in frames {
        if is_rust_panic_runtime_frame(sym) {
            if sym.contains("core::panicking::assert_failed") {
                saw_assert_failed = true;
            }
            continue;
        }
        if macro_kind == RustAssertionMacroKind::EqualityAssert && !saw_assert_failed {
            return false;
        }
        let Some((at_file, at_line)) = loc else {
            return false;
        };
        return at_line == line_num
            && backtrace_file_matches_panic_file_in_ctx(at_file, panic_file, Some(sym), ctx);
    }
    false
}

#[cfg(test)]
pub(super) fn is_rust_assertion_failure_block(
    test_name: &str,
    block: &str,
    cand_sources: &[(String, String)],
    macro_shadowed: bool,
    workspace: Option<&Path>,
    manifest_dir: Option<&str>,
) -> bool {
    is_rust_assertion_failure_block_with_ctx(
        test_name,
        block,
        cand_sources,
        macro_shadowed,
        &BacktraceWorkspaceContext {
            disk_workspace: workspace,
            report_workspace: workspace,
            manifest_dir,
            pre_run_facts: None,
        },
    )
}

#[cfg(test)]
pub(super) fn is_rust_assertion_failure_block_with_facts(
    test_name: &str,
    block: &str,
    cand_sources: &[(String, String)],
    macro_shadowed: bool,
    workspace: Option<&Path>,
    manifest_dir: Option<&str>,
    pre_run_facts: Option<&PreRunCargoWorkspaceFacts>,
) -> bool {
    is_rust_assertion_failure_block_with_ctx(
        test_name,
        block,
        cand_sources,
        macro_shadowed,
        &BacktraceWorkspaceContext {
            disk_workspace: workspace,
            report_workspace: workspace,
            manifest_dir,
            pre_run_facts,
        },
    )
}

pub(super) fn is_rust_assertion_failure_block_with_ctx(
    test_name: &str,
    block: &str,
    cand_sources: &[(String, String)],
    macro_shadowed: bool,
    ctx: &BacktraceWorkspaceContext<'_>,
) -> bool {
    if macro_shadowed {
        return false;
    }
    let lines: Vec<&str> = block.lines().collect();
    let mut matching_headers: Vec<(usize, &str, usize, usize)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if let Some((thread_name, panic_file, line_num, col_num)) = parse_panic_header_line(line)
            && thread_name == test_name
        {
            matching_headers.push((idx, panic_file, line_num, col_num));
        }
    }
    let [(header_idx, panic_file, line_num, col_num)] = matching_headers.as_slice() else {
        return false;
    };
    let Some((cand_path, cand_source)) =
        find_matching_candidate_source(panic_file, cand_sources, ctx.manifest_dir)
    else {
        return false;
    };
    let Some(macro_kind) = source_site_assertion_macro_kind(cand_source, *line_num, *col_num)
    else {
        return false;
    };
    if !verify_rust_panic_backtrace(&lines, *header_idx, cand_path, *line_num, macro_kind, ctx) {
        return false;
    }

    let Some(payload) = lines.get(header_idx + 1..).and_then(|after| {
        after
            .iter()
            .map(|l| l.trim())
            .find(|l| !l.is_empty() && !l.starts_with("note: run with `RUST_BACKTRACE="))
    }) else {
        return false;
    };

    let crash_markers = [
        "index out of bounds",
        "called `Option::unwrap()` on a `None` value",
        "called `Result::unwrap()` on an `Err` value",
        "attempt to divide by zero",
        "attempt to calculate the remainder with a divisor of zero",
        "attempt to add with overflow",
        "attempt to subtract with overflow",
        "attempt to multiply with overflow",
        "not yet implemented",
        "not implemented",
        "entered unreachable code",
    ];
    if crash_markers.iter().any(|m| payload.contains(m)) {
        return false;
    }

    match macro_kind {
        RustAssertionMacroKind::EqualityAssert => {
            payload.starts_with("assertion `left == right` failed")
                || payload.starts_with("assertion `left != right` failed")
                || payload.starts_with("assertion left == right failed")
                || payload.starts_with("assertion left != right failed")
        }
        RustAssertionMacroKind::BoolAssert => !payload.is_empty(),
    }
}
