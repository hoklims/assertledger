//! Deterministic canonical JSON serialization (UTF-16 key order + ECMA-262 numbers) and SHA-256.
//!
//! Self-contained subset per ADR-008 matching `src/core/index.ts` (`canonicalize`, `sha256Canonical`,
//! `compareOrdinal`).

#![forbid(unsafe_code)]

use crate::js;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt::Write;

/// Compare two Rust UTF-8 strings in JS UTF-16 code-unit order (`left < right ? -1 : ...`).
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

/// Compute `sha256:<64-hex>` of a UTF-8 string.
pub fn sha256_str(input: &str) -> String {
    sha256_bytes(input.as_bytes())
}

/// Escape a well-formed Rust `&str` identically to JS `JSON.stringify(string)`.
fn write_json_str(s: &str, out: &mut String) {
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

/// Escape a JS string given as UTF-16 code units identically to JS `JSON.stringify(string)`,
/// emitting lone surrogates as lowercase `\ud800`..`\udfff`.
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

/// Detect a rust-anything JS bridge marker object (`$undefined`, `$num`, `$utf16`, `$bigint`,
/// `$date`, `$bytes`, `$buffer`, `$map`, `$set`, `$object`).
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

/// Port of `canonicalize(value)` (`src/core/index.ts:253`).
pub fn canonicalize(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

/// Port of `sha256Canonical(value)` (`src/core/index.ts:336`).
pub fn sha256_canonical(value: &Value) -> Result<String, String> {
    let text = canonicalize(value)?;
    Ok(sha256_str(&text))
}

/// Serialize any `Serialize` value to a `serde_json::Value` and compute its canonical JSON.
pub fn canonicalize_serializable<T: serde::Serialize>(value: &T) -> Result<String, String> {
    let json = serde_json::to_value(value)
        .map_err(|e| format!("TypeError: Failed to serialize canonical JSON: {e}"))?;
    canonicalize(&json)
}

/// Serialize any `Serialize` value to a `serde_json::Value` and compute `sha256Canonical`.
pub fn sha256_canonical_serializable<T: serde::Serialize>(value: &T) -> Result<String, String> {
    let text = canonicalize_serializable(value)?;
    Ok(sha256_str(&text))
}
