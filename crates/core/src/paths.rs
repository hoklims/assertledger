//! Portable relative path validation and normalization (`src/core/index.ts:3974-4026`).

use crate::contracts::is_windows_reserved_device_name;
use unicode_normalization::UnicodeNormalization;

fn is_nfc(s: &str) -> bool {
    s.nfc().eq(s.chars())
}

/// Port of `normalizeRelativePath(value)` (`src/core/index.ts:3974`).
pub fn normalize_relative_path(value: &str) -> Result<String, String> {
    if value.is_empty() || value.contains('\0') {
        return Err("TypeError: Path must be a non-empty relative path".to_string());
    }
    let bytes = value.as_bytes();
    let starts_with_drive = matches!(bytes, [drive, b':', ..] if drive.is_ascii_alphabetic());
    let starts_with_slash = matches!(bytes.first(), Some(b'\\' | b'/'));
    if starts_with_drive || starts_with_slash || value.contains(':') {
        return Err("TypeError: Absolute paths and Windows ADS are forbidden".to_string());
    }
    let normalized = value.replace('\\', "/");
    let segments: Vec<&str> = normalized.split('/').collect();
    if segments
        .iter()
        .any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
    {
        return Err("TypeError: Path traversal or ambiguous segments are forbidden".to_string());
    }
    for segment in &segments {
        if !is_nfc(segment) {
            return Err("TypeError: Ambiguous Unicode path segment must use NFC".to_string());
        }
        let has_forbidden = segment.chars().any(|c| {
            let cp = c as u32;
            cp <= 0x1F || cp == 0x7F || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
        });
        if has_forbidden {
            return Err("TypeError: Control or Windows-forbidden filename character".to_string());
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err("TypeError: Ambiguous Windows path segment".to_string());
        }
        if is_windows_reserved_device_name(segment) {
            return Err("TypeError: Reserved Windows device name".to_string());
        }
    }
    Ok(segments.join("/"))
}

/// Port of `portablePathKey(path)` (`src/core/index.ts:4002`).
pub fn portable_path_key(path: &str) -> Result<String, String> {
    let normalized = normalize_relative_path(path)?;
    Ok(normalized.to_lowercase().nfc().collect())
}

/// Port of `assertSafeRelativePath(path, roots)` (`src/core/index.ts:4006`).
pub fn assert_safe_relative_path(path: &str, roots: &[String]) -> Result<String, String> {
    let normalized = normalize_relative_path(path)?;
    if roots.is_empty() {
        return Err("TypeError: At least one safe root is required".to_string());
    }
    let mut normalized_roots = Vec::with_capacity(roots.len());
    for root in roots {
        if root == "." {
            normalized_roots.push(".".to_string());
        } else {
            let trimmed = root.trim_end_matches(['\\', '/']);
            normalized_roots.push(normalize_relative_path(trimmed)?);
        }
    }
    let path_key = portable_path_key(&normalized)?;
    let mut allowed = false;
    for root in &normalized_roots {
        if root == "." {
            allowed = true;
            break;
        }
        let root_key = portable_path_key(root)?;
        if path_key == root_key
            || (path_key.starts_with(&root_key)
                && path_key.as_bytes().get(root_key.len()) == Some(&b'/'))
        {
            allowed = true;
            break;
        }
    }
    if !allowed {
        return Err("TypeError: Path is outside the allowed roots".to_string());
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_relative_path_rejects_drive_slash_and_traversal() {
        assert_eq!(normalize_relative_path("src/a.ts").unwrap(), "src/a.ts");
        assert!(normalize_relative_path("").is_err());
        assert!(normalize_relative_path("C:foo.ts").is_err());
        assert!(normalize_relative_path("C:\\foo.ts").is_err());
        assert!(normalize_relative_path("/etc/passwd").is_err());
        assert!(normalize_relative_path("\\share\\x").is_err());
        assert!(normalize_relative_path("a/b:ads").is_err());
        assert!(normalize_relative_path("a/../b").is_err());
    }
}
