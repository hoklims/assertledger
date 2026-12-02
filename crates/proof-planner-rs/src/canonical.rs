//! Deterministic canonical JSON serialization (UTF-16 key order) and SHA-256 digests.
//!
//! Self-contained per ADR-008; matches `sha256Canonical` from `src/core/index.ts`.

#![forbid(unsafe_code)]

use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt::Write;

/// Compare two UTF-8 strings in JS UTF-16 code-unit order (`left < right ? -1 : ...`).
pub fn compare_utf16_ordinal(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// Lowercase 64-character hex SHA-256 digest of raw bytes.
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

/// Compute `sha256:<64-hex>` of a UTF-8 string.
pub fn sha256_str(input: &str) -> String {
    format!("sha256:{}", sha256_hex(input.as_bytes()))
}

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

fn write_canonical_object(map: &Map<String, Value>, out: &mut String) -> Result<(), String> {
    out.push('{');
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_by(|a, b| compare_utf16_ordinal(a, b));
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

fn write_canonical_number(num: &serde_json::Number, out: &mut String) -> Result<(), String> {
    if let Some(i) = num.as_i64() {
        let _ = write!(out, "{i}");
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        let _ = write!(out, "{u}");
        return Ok(());
    }
    let f = num
        .as_f64()
        .ok_or_else(|| "TypeError: Canonical JSON requires finite numbers".to_string())?;
    if !f.is_finite() {
        return Err("TypeError: Canonical JSON requires finite numbers".to_string());
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    if f.fract() == 0.0 && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f) {
        let _ = write!(out, "{}", f as i64);
        return Ok(());
    }
    let _ = write!(out, "{f}");
    Ok(())
}

fn write_canonical_value(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => write_canonical_number(num, out)?,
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
        Value::Object(map) => write_canonical_object(map, out)?,
    }
    Ok(())
}

/// Canonicalize a `serde_json::Value` identically to `src/core/index.ts:canonicalize`.
pub fn canonicalize(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

/// Compute `sha256Canonical` of a `serde_json::Value`.
pub fn sha256_canonical(value: &Value) -> Result<String, String> {
    let text = canonicalize(value)?;
    Ok(sha256_str(&text))
}

/// Serialize `value` to `serde_json::Value` and compute `sha256Canonical`.
pub fn sha256_canonical_serializable<T: Serialize>(value: &T) -> Result<String, String> {
    let json = serde_json::to_value(value)
        .map_err(|err| format!("TypeError: Failed to serialize canonical JSON: {err}"))?;
    sha256_canonical(&json)
}
