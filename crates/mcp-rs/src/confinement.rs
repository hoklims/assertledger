//! Repository root confinement (`src/mcp/index.ts:82-96`).
//!
//! Resolves both the requested root and every allowed root through canonical realpath
//! (`engine_rs::common::node_realpath`, which strips Windows extended-length `\\?\` prefixes)
//! so symlinks or `..` segments cannot escape `--root`.

#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};

use engine_rs::common::node_realpath;

/// Exact error code returned when a requested repository root lies outside all allowed roots.
pub const MCP_REPOSITORY_ROOT_FORBIDDEN: &str = "MCP_REPOSITORY_ROOT_FORBIDDEN";

/// Exact error code returned when `--root` does not resolve to an existing directory.
pub const MCP_ROOT_NOT_DIRECTORY: &str = "MCP_ROOT_NOT_DIRECTORY";

/// Lexical path resolution matching Node's `path.resolve(cwd, argument)`.
pub fn resolve_path_like_node(cwd: &Path, argument: &str) -> PathBuf {
    let input = Path::new(argument);
    let mut resolved = if input.is_absolute() {
        PathBuf::new()
    } else {
        cwd.to_path_buf()
    };

    for component in input.components() {
        match component {
            Component::Prefix(prefix) => {
                resolved = PathBuf::from(prefix.as_os_str());
            }
            Component::RootDir => {
                resolved.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => {
                resolved.push(part);
            }
        }
    }
    resolved
}

fn is_path_within(root: &Path, candidate: &Path) -> bool {
    #[cfg(windows)]
    {
        let root_components: Vec<String> = root
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let candidate_components: Vec<String> = candidate
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        candidate_components.len() >= root_components.len()
            && candidate_components[..root_components.len()] == root_components[..]
    }

    #[cfg(not(windows))]
    {
        candidate.strip_prefix(root).is_ok()
    }
}

/// Port of `confinedRepositoryRoot(requestedRoot)` (`src/mcp/index.ts:82-96`).
///
/// Resolves `requested_root` and every entry of `allowed_roots` via `node_realpath`
/// (`std::fs::canonicalize` + Windows `\\?\` stripping) and rejects any path that is not
/// equal to or strictly inside at least one allowed root with `MCP_REPOSITORY_ROOT_FORBIDDEN`.
pub fn confined_repository_root(
    requested_root: &str,
    allowed_roots: &[PathBuf],
) -> Result<String, String> {
    let requested = node_realpath(Path::new(requested_root)).map_err(|err| err.to_string())?;
    let mut resolved_allowed = Vec::with_capacity(allowed_roots.len());
    for root in allowed_roots {
        resolved_allowed.push(node_realpath(root).map_err(|err| err.to_string())?);
    }

    let permitted = resolved_allowed
        .iter()
        .any(|allowed| is_path_within(allowed, &requested));
    if !permitted {
        return Err(MCP_REPOSITORY_ROOT_FORBIDDEN.to_string());
    }
    Ok(requested.to_string_lossy().into_owned())
}
