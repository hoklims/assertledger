//! The Rust port of `src/contracts/` bridged exports.

#![forbid(unsafe_code)]

use unicode_normalization::UnicodeNormalization;

/// Check whether a segment is a Windows reserved device name (case-insensitive):
/// `CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, either alone or before `.`.
pub fn is_windows_reserved_device_name(segment: &str) -> bool {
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

/// Port of `initPortablePath` (`src/contracts/index.ts:3176`).
pub fn is_init_portable_path(value: &str) -> bool {
    if value.is_empty()
        || value.contains('\0')
        || value.contains('\\')
        || value.contains(':')
        || value.starts_with('/')
    {
        return false;
    }
    for segment in value.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        if !segment.nfc().eq(segment.chars()) {
            return false;
        }
        if segment.chars().any(|c| {
            let cp = c as u32;
            cp <= 0x1f || cp == 0x7f || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
        }) {
            return false;
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return false;
        }
        if is_windows_reserved_device_name(segment) {
            return false;
        }
    }
    true
}

/// Port of `isRepositoryExcludeName` (`src/contracts/index.ts:3207`).
pub fn is_repository_exclude_name(value: String) -> Result<bool, String> {
    Ok(
        value.encode_utf16().count() <= 512
            && !value.contains('/')
            && is_init_portable_path(&value),
    )
}
