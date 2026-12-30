//! Deterministic canonical JSON serialization (UTF-16 key order + ECMA-262 numbers) and SHA-256.
//!
//! Port of `canonicalize`, `sha256`, `sha256Canonical`, and `compareOrdinal` from
//! `src/core/index.ts:210-380`.

use crate::js;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt::Write;

/// Compare two Rust UTF-8 strings in JS UTF-16 code-unit order (`left < right ? -1 : ...`).
pub fn compare_ordinal(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// Compare two UTF-16 code-unit slices in JS ordinal order.
pub fn compare_utf16_units(left: &[u16], right: &[u16]) -> Ordering {
    left.cmp(right)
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
            // JS parses every JSON number as an IEEE-754 f64; converting through f64 reproduces
            // JS precision limits (e.g. 9007199254740993 -> 9007199254740992) and overflow refusal.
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

/// Decode a JS-JSON string preserving lone surrogates as `{"$utf16": [...]}` markers and handling
/// numeric overflow (`1e400`) identically to JS `JSON.parse` (returning `{"$num": "Infinity"}` /
/// `"-Infinity"` so `canonicalize` refuses it).
///
/// Useful for differential testing against JS `JSON.parse` edge oracles (`tests/edge-oracles/`).
pub fn parse_js_json(input: &str) -> Result<Value, String> {
    let bytes = input.as_bytes();
    let mut p = JsJsonParser { bytes, pos: 0 };
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("SyntaxError: Unexpected trailing JSON characters".to_string());
    }
    Ok(val)
}

struct JsJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsJsonParser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(Value::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'"') => {
                let units = self.parse_string_utf16()?;
                Ok(js::utf16_string(&units))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    items.push(self.parse_value()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err("SyntaxError: Expected ',' or ']'".to_string()),
                    }
                }
                Ok(Value::Array(items))
            }
            Some(b'{') => {
                self.pos += 1;
                let mut map = Map::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err("SyntaxError: Expected string key".to_string());
                    }
                    let key_units = self.parse_string_utf16()?;
                    let key = String::from_utf16(&key_units)
                        .map_err(|_| "SyntaxError: Lone surrogate in object key".to_string())?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("SyntaxError: Expected ':'".to_string());
                    }
                    self.pos += 1;
                    let val = self.parse_value()?;
                    map.insert(key, val);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err("SyntaxError: Expected ',' or '}'".to_string()),
                    }
                }
                Ok(Value::Object(map))
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err("SyntaxError: Unexpected token".to_string()),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        let end = self.pos.saturating_add(expected.len());
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(())
        } else {
            Err("SyntaxError: Invalid literal".to_string())
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.saturating_add(4);
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "SyntaxError: Truncated \\u escape".to_string())?;
        let text = std::str::from_utf8(slice)
            .map_err(|_| "SyntaxError: Invalid \\u escape".to_string())?;
        let val = u16::from_str_radix(text, 16)
            .map_err(|_| "SyntaxError: Invalid hex in \\u escape".to_string())?;
        self.pos = end;
        Ok(val)
    }

    fn parse_string_utf16(&mut self) -> Result<Vec<u16>, String> {
        self.pos += 1; // opening '"'
        let mut units = Vec::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(units);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "SyntaxError: Truncated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => units.push(b'"' as u16),
                    b'\\' => units.push(b'\\' as u16),
                    b'/' => units.push(b'/' as u16),
                    b'b' => units.push(0x0008),
                    b'f' => units.push(0x000C),
                    b'n' => units.push(0x000A),
                    b'r' => units.push(0x000D),
                    b't' => units.push(0x0009),
                    b'u' => units.push(self.parse_hex4()?),
                    _ => return Err("SyntaxError: Unknown escape".to_string()),
                }
            } else {
                let slice = self
                    .bytes
                    .get(self.pos..)
                    .ok_or_else(|| "SyntaxError: Unexpected EOF".to_string())?;
                let rest = std::str::from_utf8(slice)
                    .map_err(|_| "SyntaxError: Invalid UTF-8".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "SyntaxError: Unexpected EOF".to_string())?;
                let mut buf = [0u16; 2];
                units.extend_from_slice(ch.encode_utf16(&mut buf));
                self.pos += ch.len_utf8();
            }
        }
        Err("SyntaxError: Unterminated string".to_string())
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "SyntaxError: Invalid number".to_string())?;
        let text =
            std::str::from_utf8(slice).map_err(|_| "SyntaxError: Invalid number".to_string())?;
        let f: f64 = text
            .parse()
            .map_err(|_| "SyntaxError: Invalid number".to_string())?;
        Ok(js::number(f))
    }
}
