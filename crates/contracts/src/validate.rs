//! Validation primitives mirroring `zod@4.6.7` semantics documented in `rust/research/zod.md`.
//!
//! Key guarantees:
//! - String length checks count **Unicode code points** (`s.chars().count()`), never UTF-8 bytes.
//! - `z.int()` accepts safe integer JSON numbers including `1.0` and `-0.0`, and rejects
//!   integers outside `[-9_007_199_254_740_991, 9_007_199_254_740_991]`.
//! - Strict object parsing rejects unknown keys and strictly distinguishes absent (`optional`)
//!   vs explicit `null` (`nullable`) vs 3-state `nullable().optional()`.
//! - Array length bounds are checked **before** element validation (matching `contracts.test.ts`).

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
pub const MIN_SAFE_INTEGER: i64 = -9_007_199_254_740_991;

/// Three-state value for Zod `.nullable().optional()` fields (e.g., `exitCode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionalNullable<T> {
    #[default]
    Absent,
    Null,
    Value(T),
}

impl<T> OptionalNullable<T> {
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

impl<T: Serialize> Serialize for OptionalNullable<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Absent | Self::Null => serializer.serialize_none(),
            Self::Value(v) => v.serialize(serializer),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for OptionalNullable<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let opt = Option::<T>::deserialize(deserializer)?;
        Ok(match opt {
            None => Self::Null,
            Some(v) => Self::Value(v),
        })
    }
}

/// Count Unicode scalar values (code points), matching Zod 4's `util.codePointLength`.
#[inline]
pub fn code_point_len(s: &str) -> usize {
    s.chars().count()
}

/// Parse a JSON number as a JS safe integer (`Number.isSafeInteger`).
/// Accepts `1.0` and `-0.0` (normalized to `0`); rejects strings, non-integers, and `|n| > 2^53 - 1`.
pub fn parse_js_safe_int(value: &Value) -> Option<i64> {
    let num = value.as_number()?;
    if let Some(i) = num.as_i64() {
        if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
            return Some(i);
        }
        return None;
    }
    if let Some(u) = num.as_u64() {
        if u <= MAX_SAFE_INTEGER as u64 {
            return Some(u as i64);
        }
        return None;
    }
    if let Some(f) = num.as_f64()
        && f.is_finite()
        && f.fract() == 0.0
        && (MIN_SAFE_INTEGER as f64..=MAX_SAFE_INTEGER as f64).contains(&f)
    {
        let i = f as i64;
        return Some(if i == 0 { 0 } else { i });
    }
    None
}

/// Parse a JSON number as a finite non-negative `f64` (`z.number().finite().min(0)`).
pub fn parse_finite_nonneg_f64(value: &Value) -> Option<f64> {
    let f = value.as_f64()?;
    if f.is_finite() && f >= 0.0 {
        Some(if f == 0.0 { 0.0 } else { f })
    } else {
        None
    }
}

/// Validate `z.int()` with inclusive `[min, max]` bounds.
pub fn parse_int_range(value: &Value, min: i64, max: i64, path: &str) -> Result<i64, String> {
    let n = parse_js_safe_int(value)
        .ok_or_else(|| format!("{path}: Invalid input: expected safe integer"))?;
    if n < min {
        return Err(format!("{path}: Too small: expected >= {min}"));
    }
    if n > max {
        return Err(format!("{path}: Too big: expected <= {max}"));
    }
    Ok(n)
}

/// Validate `z.string()` with optional Unicode code-point min/max bounds.
pub fn parse_string_bounds(
    value: &Value,
    min: Option<usize>,
    max: Option<usize>,
    path: &str,
) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    let len = code_point_len(s);
    if let Some(min_len) = min
        && len < min_len
    {
        return Err(format!(
            "{path}: Too small: expected string to have >={min_len} characters"
        ));
    }
    if let Some(max_len) = max
        && len > max_len
    {
        return Err(format!(
            "{path}: Too big: expected string to have <={max_len} characters"
        ));
    }
    Ok(s.to_string())
}

pub fn parse_bool(value: &Value, path: &str) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| format!("{path}: Invalid input: expected boolean"))
}

pub fn parse_literal_str(value: &Value, expected: &str, path: &str) -> Result<String, String> {
    match value.as_str() {
        Some(s) if s == expected => Ok(s.to_string()),
        _ => Err(format!("{path}: Invalid input: expected \"{expected}\"")),
    }
}

pub fn parse_literal_int(value: &Value, expected: i64, path: &str) -> Result<i64, String> {
    match parse_js_safe_int(value) {
        Some(n) if n == expected => Ok(n),
        _ => Err(format!("{path}: Invalid input: expected {expected}")),
    }
}

pub fn parse_literal_bool(value: &Value, expected: bool, path: &str) -> Result<bool, String> {
    match value.as_bool() {
        Some(b) if b == expected => Ok(b),
        _ => Err(format!("{path}: Invalid input: expected {expected}")),
    }
}

pub fn parse_null(value: &Value, path: &str) -> Result<(), String> {
    if value.is_null() {
        Ok(())
    } else {
        Err(format!("{path}: Invalid input: expected null"))
    }
}

pub fn parse_enum_str(value: &Value, allowed: &[&str], path: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    if allowed.contains(&s) {
        Ok(s.to_string())
    } else {
        Err(format!(
            "{path}: Invalid option: expected one of {}",
            allowed.join("|")
        ))
    }
}

/// Validate an array, checking length bounds **before** validating elements
/// (preserves Zod's check order tested in `tests/contracts.test.ts:269`).
pub fn parse_array<T>(
    value: &Value,
    min: Option<usize>,
    max: Option<usize>,
    path: &str,
    mut parse_item: impl FnMut(&Value, &str) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let arr = value
        .as_array()
        .ok_or_else(|| format!("{path}: Invalid input: expected array"))?;
    if let Some(min_len) = min
        && arr.len() < min_len
    {
        return Err(format!(
            "{path}: Too small: expected array to have >={min_len} items"
        ));
    }
    if let Some(max_len) = max
        && arr.len() > max_len
    {
        return Err(format!(
            "{path}: Too big: expected array to have <={max_len} items"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        out.push(parse_item(item, &item_path)?);
    }
    Ok(out)
}

/// Strict JSON object reader that forbids unknown keys (`z.strictObject` / `.object(...).strict()`).
pub struct StrictObj<'a> {
    map: &'a Map<String, Value>,
    path: String,
    seen: HashSet<&'static str>,
}

impl<'a> StrictObj<'a> {
    pub fn new(value: &'a Value, path: &str) -> Result<Self, String> {
        let map = value
            .as_object()
            .ok_or_else(|| format!("{path}: Invalid input: expected object"))?;
        Ok(Self {
            map,
            path: path.to_string(),
            seen: HashSet::new(),
        })
    }

    pub fn field_path(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_string()
        } else {
            format!("{}.{key}", self.path)
        }
    }

    /// Required key (absent -> error).
    pub fn req(&mut self, key: &'static str) -> Result<&'a Value, String> {
        self.seen.insert(key);
        self.map.get(key).ok_or_else(|| {
            format!(
                "{}: Invalid input: expected value, received undefined",
                self.field_path(key)
            )
        })
    }

    /// Required nullable key (absent -> error, `null` -> `Ok(None)`, value -> `Ok(Some(v))`).
    pub fn req_nullable(&mut self, key: &'static str) -> Result<Option<&'a Value>, String> {
        let v = self.req(key)?;
        if v.is_null() { Ok(None) } else { Ok(Some(v)) }
    }

    /// Optional non-nullable key (absent -> `Ok(None)`, `null` -> error, value -> `Ok(Some(v))`).
    pub fn opt(&mut self, key: &'static str) -> Result<Option<&'a Value>, String> {
        self.seen.insert(key);
        match self.map.get(key) {
            None => Ok(None),
            Some(Value::Null) => Err(format!(
                "{}: Invalid input: expected value, received null",
                self.field_path(key)
            )),
            Some(v) => Ok(Some(v)),
        }
    }

    /// Optional AND nullable key (absent -> `Absent`, `null` -> `Null`, value -> `Value(v)`).
    pub fn opt_nullable(&mut self, key: &'static str) -> OptionalNullable<&'a Value> {
        self.seen.insert(key);
        match self.map.get(key) {
            None => OptionalNullable::Absent,
            Some(Value::Null) => OptionalNullable::Null,
            Some(v) => OptionalNullable::Value(v),
        }
    }

    /// Verify no unrecognized keys exist on the object.
    pub fn finish(self) -> Result<(), String> {
        let mut unknown = Vec::new();
        for key in self.map.keys() {
            if !self.seen.contains(key.as_str()) {
                unknown.push(key.as_str());
            }
        }
        if unknown.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{}: Unrecognized key(s) in object: {}",
                self.path,
                unknown.join(", ")
            ))
        }
    }
}

// ---- Regex & string predicates (ASCII-only matching JS regexes without Unicode \w/\d) ----

pub fn is_valid_identifier(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 128
        && first.is_ascii_alphanumeric()
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn parse_identifier(value: &Value, path: &str) -> Result<String, String> {
    let s = parse_string_bounds(value, Some(1), Some(128), path)?;
    if !is_valid_identifier(&s) {
        return Err(format!("{path}: Invalid identifier"));
    }
    Ok(s)
}

pub fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_sha256_digest(value: &Value, path: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    if !is_valid_sha256_digest(s) {
        return Err(format!("{path}: Invalid sha256 digest"));
    }
    Ok(s.to_string())
}

pub fn is_valid_reason_code(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 128
        && first.is_ascii_uppercase()
        && rest
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

pub fn parse_reason_code(value: &Value, path: &str) -> Result<String, String> {
    let s = parse_string_bounds(value, Some(1), Some(128), path)?;
    if !is_valid_reason_code(&s) {
        return Err(format!("{path}: Invalid reason code"));
    }
    Ok(s)
}

pub fn is_valid_diagnostic_code(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 96
        && first.is_ascii_uppercase()
        && rest
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Port of `EnvironmentVariableSchema` (`src/contracts/index.ts:90-96`) without regex lookaround.
/// Respects JS `.` semantics (rejecting `\n`, `\r`, `\u{2028}`, `\u{2029}`) and Unicode code point bounds.
pub fn is_valid_env_var(s: &str) -> bool {
    let cp = code_point_len(s);
    if !(1..=128).contains(&cp) {
        return false;
    }
    if s.chars()
        .any(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
    {
        return false;
    }
    if s.eq_ignore_ascii_case("NODE_OPTIONS") {
        return false;
    }
    if s.len() >= 10
        && let Some(prefix) = s.get(..10)
        && (prefix.eq_ignore_ascii_case("TESTFORGE_") || prefix.eq_ignore_ascii_case("NODE_TEST_"))
    {
        return false;
    }
    true
}

pub fn parse_env_var(value: &Value, path: &str) -> Result<String, String> {
    let s = parse_string_bounds(value, Some(1), Some(128), path)?;
    if !is_valid_env_var(&s) {
        return Err(format!("{path}: Invalid environment variable"));
    }
    Ok(s)
}

pub fn is_valid_container_image_reference(s: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = RE
        .get_or_init(|| {
            Regex::new(
                r"^(?-u)(?:[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?/)?[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?@sha256:[a-f0-9]{64}$",
            )
            .ok()
        })
        .as_ref()
    else {
        return false;
    };
    code_point_len(s) <= 512 && re.is_match(s)
}

pub fn parse_container_image_reference(value: &Value, path: &str) -> Result<String, String> {
    let s = parse_string_bounds(value, None, Some(512), path)?;
    if !is_valid_container_image_reference(&s) {
        return Err(format!("{path}: Invalid container image reference"));
    }
    Ok(s)
}

pub fn is_valid_git_object_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_git_object_id(value: &Value, path: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    if !is_valid_git_object_id(s) {
        return Err(format!("{path}: Invalid Git object id"));
    }
    Ok(s.to_string())
}

pub fn is_valid_base64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn parse_base64url(value: &Value, max: Option<usize>, path: &str) -> Result<String, String> {
    let s = parse_string_bounds(value, Some(1), max, path)?;
    if !is_valid_base64url(&s) {
        return Err(format!("{path}: Invalid base64url string"));
    }
    Ok(s)
}

pub fn is_valid_secret_share(s: &str) -> bool {
    s.len() == 43 && is_valid_base64url(s)
}

pub fn parse_secret_share(value: &Value, path: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    if !is_valid_secret_share(s) {
        return Err(format!("{path}: Invalid secret share"));
    }
    Ok(s.to_string())
}

pub fn is_valid_trusted_matcher_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 128
        && (first.is_ascii_alphabetic() || matches!(first, b'_' | b'$'))
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
}

pub fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn parse_ascii_digits(value: &Value, path: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    if !is_ascii_digits(s) {
        return Err(format!("{path}: Expected decimal digit string"));
    }
    Ok(s.to_string())
}

pub fn is_valid_semver_node(s: &str) -> bool {
    let (core, suffix) = match s.find(['-', '+']) {
        Some(idx) => match s.split_at_checked(idx) {
            Some((head, tail)) => (head, Some(tail)),
            None => return false,
        },
        None => (s, None),
    };
    let mut parts = core.split('.');
    let valid_core = matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None)
            if is_ascii_digits(a) && is_ascii_digits(b) && is_ascii_digits(c)
    );
    if !valid_core {
        return false;
    }
    match suffix {
        None => true,
        Some(rest) => rest.as_bytes().split_first().is_some_and(|(_, tail)| {
            !tail.is_empty()
                && tail
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        }),
    }
}

pub fn is_valid_ed25519_base64_sig(s: &str) -> bool {
    let Some(body) = s.strip_suffix("==") else {
        return false;
    };
    body.len() == 86
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Check that a `serde_json::Value` is valid JSON (`z.json()`):
/// Every `serde_json::Value` parsed from JSON is already valid JSON; this helper also rejects
/// any manually constructed non-finite number.
pub fn is_valid_json_value(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64() || n.as_f64().is_some_and(f64::is_finite),
        Value::Array(items) => items.iter().all(is_valid_json_value),
        Value::Object(map) => map.values().all(is_valid_json_value),
    }
}

/// Check strictly ascending unique string order (UTF-16 code unit order matching JS `<`).
pub fn strictly_sorted_utf16(values: &[String]) -> bool {
    values.windows(2).all(|w| match w {
        [left, right] => crate::canonical::compare_utf16(left, right) == std::cmp::Ordering::Less,
        _ => true,
    })
}

struct StrictUniqueJsonValue(Value);

impl<'de> Deserialize<'de> for StrictUniqueJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        use std::fmt;

        struct UniqueValueVisitor;

        impl<'de> Visitor<'de> for UniqueValueVisitor {
            type Value = Value;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
                serde_json::Number::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_string()))
            }

            fn visit_string<E: Error>(self, v: String) -> Result<Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E: Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E: Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(StrictUniqueJsonValue(elem)) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(Value::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut out = Map::new();
                while let Some((key, StrictUniqueJsonValue(val))) = map.next_entry::<String, _>()? {
                    if out.contains_key(&key) {
                        return Err(A::Error::custom(format!("Duplicate JSON key: {key}")));
                    }
                    out.insert(key, val);
                }
                Ok(Value::Object(out))
            }
        }

        deserializer
            .deserialize_any(UniqueValueVisitor)
            .map(StrictUniqueJsonValue)
    }
}

/// Parse a raw JSON string into `serde_json::Value` while strictly rejecting duplicate keys
/// in any object at any nesting depth as well as trailing characters.
pub fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let StrictUniqueJsonValue(value) =
        StrictUniqueJsonValue::deserialize(&mut de).map_err(|err| err.to_string())?;
    de.end().map_err(|err| err.to_string())?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_predicate_boundaries_reject_invalid_inputs() {
        assert!(is_valid_identifier("a0._-"));
        assert!(!is_valid_identifier(""));
        assert!(!is_valid_identifier("-bad"));
        assert!(!is_valid_identifier("a".repeat(129).as_str()));

        assert!(is_valid_reason_code("OK_1"));
        assert!(!is_valid_reason_code(""));
        assert!(!is_valid_reason_code("1BAD"));
        assert!(!is_valid_reason_code("bad"));

        assert!(is_valid_diagnostic_code("A"));
        assert!(is_valid_diagnostic_code(&"A".repeat(96)));
        assert!(!is_valid_diagnostic_code(&"A".repeat(97)));
        assert!(!is_valid_diagnostic_code(""));

        assert!(is_valid_trusted_matcher_name("$toEqual_1"));
        assert!(!is_valid_trusted_matcher_name(""));
        assert!(!is_valid_trusted_matcher_name("1match"));
    }

    #[test]
    fn semver_container_and_signature_boundaries_reject_invalid_inputs() {
        assert!(is_valid_semver_node("22.14.0"));
        assert!(is_valid_semver_node("22.14.0-rc.1"));
        assert!(is_valid_semver_node("22.14.0+build.1"));
        assert!(!is_valid_semver_node("22.14"));
        assert!(!is_valid_semver_node("22.14.0-"));
        assert!(!is_valid_semver_node("22.14.0-rc+build"));
        assert!(!is_valid_semver_node("v22.14.0"));

        let digest = format!("sha256:{}", "a".repeat(64));
        assert!(is_valid_container_image_reference(&format!(
            "ghcr.io:443/org/img:v1@{digest}"
        )));
        assert!(!is_valid_container_image_reference(
            "ghcr.io/org/img:latest"
        ));

        assert!(is_valid_ed25519_base64_sig(&format!(
            "{}==",
            "A".repeat(86)
        )));
        assert!(!is_valid_ed25519_base64_sig(&format!(
            "{}=",
            "A".repeat(87)
        )));
        assert!(!is_valid_ed25519_base64_sig(&format!(
            "{}===",
            "A".repeat(85)
        )));
    }
}
