//! Portable relative path validation and normalization (`src/core/index.ts:3974-4004`).
//!
//! Self-contained subset per ADR-008.

#![forbid(unsafe_code)]

use unicode_normalization::UnicodeNormalization;

fn is_nfc(s: &str) -> bool {
    s.nfc().eq(s.chars())
}

/// Check whether a segment is a Windows reserved device name (case-insensitive):
/// `CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, either alone or before `.`.
pub(crate) fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    if stem.len() == 3 {
        stem.eq_ignore_ascii_case("con")
            || stem.eq_ignore_ascii_case("prn")
            || stem.eq_ignore_ascii_case("aux")
            || stem.eq_ignore_ascii_case("nul")
    } else if stem.len() == 4 {
        let bytes = stem.as_bytes();
        let last = bytes[3];
        if !(b'1'..=b'9').contains(&last) {
            return false;
        }
        let prefix = &stem[..3];
        prefix.eq_ignore_ascii_case("com") || prefix.eq_ignore_ascii_case("lpt")
    } else {
        false
    }
}

/// Port of `normalizeRelativePath(value)` (`src/core/index.ts:3974`).
pub fn normalize_relative_path(value: &str) -> Result<String, String> {
    if value.is_empty() || value.contains('\0') {
        return Err("TypeError: Path must be a non-empty relative path".to_string());
    }
    let bytes = value.as_bytes();
    let starts_with_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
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
