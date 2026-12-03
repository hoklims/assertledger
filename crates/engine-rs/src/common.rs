//! Self-contained shared deterministic helpers for `engine-rs` (ADR-008):
//! canonical JSON, SHA-256 digests, UTF-16 ordinal sorting, portable path normalization,
//! and RFC 3339 timestamps.

#![forbid(unsafe_code)]

use crate::js;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};
use unicode_normalization::UnicodeNormalization;

/// Compare two UTF-8 strings in JS UTF-16 code-unit order (`left < right ? -1 : ...`).
pub fn compare_ordinal(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// Lowercase 64-char hex SHA-256 digest of raw bytes (without `sha256:` prefix).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Compute `sha256:<64-hex>` of raw bytes.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Stream-hash a file from disk into `sha256:<64-hex>` using a fixed 16 KiB buffer.
pub fn sha256_file_streaming(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Compute `sha256:<64-hex>` of a UTF-8 string.
pub fn sha256_str(input: &str) -> String {
    sha256_bytes(input.as_bytes())
}

/// Escape a well-formed Rust `&str` identically to JS `JSON.stringify(string)`.
pub fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Escape a UTF-16 code-unit slice identically to JS `JSON.stringify(string)`.
pub fn write_json_utf16(units: &[u16], out: &mut String) {
    out.push('"');
    for decoded in char::decode_utf16(units.iter().copied()) {
        match decoded {
            Ok('"') => out.push_str("\\\""),
            Ok('\\') => out.push_str("\\\\"),
            Ok('\u{0008}') => out.push_str("\\b"),
            Ok('\u{000C}') => out.push_str("\\f"),
            Ok('\n') => out.push_str("\\n"),
            Ok('\r') => out.push_str("\\r"),
            Ok('\t') => out.push_str("\\t"),
            Ok(c) if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            Ok(c) => out.push(c),
            Err(unpaired) => {
                let _ = write!(out, "\\u{:04x}", unpaired.unpaired_surrogate());
            }
        }
    }
    out.push('"');
}

pub fn json_stringify_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    write_json_str(s, &mut out);
    out
}

fn single_marker(map: &Map<String, Value>) -> Option<(&str, &Value)> {
    if map.len() != 1 {
        return None;
    }
    let (k, v) = map.iter().next()?;
    match k.as_str() {
        "$undefined" | "$utf16" | "$num" | "$bigint" | "$date" | "$bytes" | "$buffer" | "$map"
        | "$set" | "$object" => Some((k.as_str(), v)),
        _ => None,
    }
}

fn write_canonical_object(map: &Map<String, Value>, out: &mut String) -> Result<(), String> {
    out.push('{');
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_by(|a, b| compare_ordinal(a, b));
    for (idx, key) in keys.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(key, out);
        out.push(':');
        if let Some(val) = map.get(*key) {
            write_canonical_value(val, out)?;
        }
    }
    out.push('}');
    Ok(())
}

fn write_canonical_number(n: f64, out: &mut String) -> Result<(), String> {
    if !n.is_finite() {
        return Err("TypeError: Canonical JSON requires finite numbers".to_string());
    }
    out.push_str(&js::number_to_string(n));
    Ok(())
}

fn write_canonical_value(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            let f = num
                .as_f64()
                .ok_or_else(|| "TypeError: Canonical JSON requires finite numbers".to_string())?;
            write_canonical_number(f, out)?;
        }
        Value::String(s) => write_json_str(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            if let Some((marker, inner)) = single_marker(map) {
                match marker {
                    "$undefined" if inner == &Value::Bool(true) => {
                        return Err(
                            "TypeError: undefined is not a canonical JSON value".to_string()
                        );
                    }
                    "$num" => {
                        if let Some(f) = js::as_number(value) {
                            return write_canonical_number(f, out);
                        }
                    }
                    "$utf16" => {
                        if let Some(arr) = inner.as_array() {
                            let mut units = Vec::with_capacity(arr.len());
                            let mut all_u16 = true;
                            for item in arr {
                                if let Some(u) = item.as_u64().and_then(|v| u16::try_from(v).ok()) {
                                    units.push(u);
                                } else {
                                    all_u16 = false;
                                    break;
                                }
                            }
                            if all_u16 {
                                write_json_utf16(&units, out);
                                return Ok(());
                            }
                        }
                    }
                    "$bigint" => {
                        return Err(
                            "TypeError: Unsupported canonical JSON value: bigint".to_string()
                        );
                    }
                    "$date" | "$bytes" | "$buffer" | "$map" | "$set" => {
                        return Err("TypeError: Canonical JSON requires plain objects".to_string());
                    }
                    "$object" => {
                        if let Some(inner_map) = inner.as_object() {
                            return write_canonical_object(inner_map, out);
                        }
                    }
                    _ => {}
                }
            }
            write_canonical_object(map, out)?;
        }
    }
    Ok(())
}

/// Deterministic canonical JSON string matching `src/core/index.ts:canonicalize`.
pub fn canonicalize(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

/// `sha256:<64-hex>` of canonical JSON.
pub fn sha256_canonical(value: &Value) -> Result<String, String> {
    let text = canonicalize(value)?;
    Ok(sha256_str(&text))
}

/// Whether `segment` is a Windows reserved device name (matching `src/contracts/index.ts`).
pub fn is_windows_reserved_device_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        base.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn is_nfc(s: &str) -> bool {
    s.nfc().eq(s.chars())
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

/// JS `Number.isSafeInteger` check.
pub fn is_safe_integer(value: f64) -> bool {
    value.is_finite() && value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0
}

/// Format a Unix epoch millisecond timestamp as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.sssZ`).
pub fn format_unix_ms_rfc3339(epoch_ms: u128) -> String {
    let total_secs = (epoch_ms / 1000) as i64;
    let millis = (epoch_ms % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Current UTC timestamp as ISO-8601 string (`Date.prototype.toISOString()`).
pub fn rfc3339_now() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format_unix_ms_rfc3339(ms)
}

/// Strip Windows extended-length verbatim path prefix (`\\?\`) to match Node's `fs.realpath` output.
pub fn normalize_realpath_string(path: &std::path::Path) -> String {
    let s = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    s.into_owned()
}

/// Canonicalize a path via `std::fs::canonicalize` and normalize away Windows `\\?\` prefix.
pub fn node_realpath(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let canonical = std::fs::canonicalize(path)?;
    Ok(std::path::PathBuf::from(normalize_realpath_string(
        &canonical,
    )))
}
