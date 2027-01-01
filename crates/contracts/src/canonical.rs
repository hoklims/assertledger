//! Canonical JSON serialization (ECMA-262 key sorting and number formatting) and SHA-256 digests.
//!
//! Matches `initCanonicalize` (`src/contracts/index.ts:3149`) and `canonicalize` (`src/core/index.ts`):
//! - Object keys sorted in UTF-16 code-unit order (`Array.prototype.sort()` / `compareOrdinal`).
//! - Numbers formatted identically to JS `JSON.stringify` (`-0` -> `"0"`, integer floats -> integer).
//! - Non-finite numbers rejected with `REPOSITORY_INIT_CANONICAL_INVALID`.

use crate::error::ContractError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

/// Compare two strings in UTF-16 code-unit order (matching JS `<` / `>` and `Array.prototype.sort()`).
pub fn compare_utf16(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// Format an `f64` identically to ECMA-262 `Number::toString` / `JSON.stringify(number)`.
/// Returns `None` for non-finite numbers (`NaN`, `±Infinity`).
pub fn format_js_number(n: f64) -> Option<String> {
    if !n.is_finite() {
        return None;
    }
    if n == 0.0 {
        return Some("0".to_string());
    }
    // Exact integer in JS non-exponential range (|n| < 1e21).
    let abs = n.abs();
    if n.fract() == 0.0 && abs < 1e21 {
        if abs <= 9_007_199_254_740_991.0 {
            return Some(format!("{}", n as i64));
        }
        // Exact integer between 2^53 and 1e21 fits in i128.
        return Some(format!("{}", n as i128));
    }
    // For general finite f64 values, use serde_json's ryu formatting and normalize exponent notation
    // to ECMA-262 rules (ECMA-262 uses fixed notation for 1e-6 <= |n| < 1e21, exponential with
    // explicit `+` sign on positive exponents otherwise).
    let raw = serde_json::to_string(&n).ok()?;
    Some(normalize_ryu_to_ecma(&raw, n))
}

fn normalize_ryu_to_ecma(ryu: &str, n: f64) -> String {
    let abs = n.abs();
    if (1e-6..1e21).contains(&abs) {
        if let Some(s) = expand_if_exponential(ryu) {
            return strip_trailing_dot_zero(&s);
        }
        return strip_trailing_dot_zero(ryu);
    }
    // Exponential notation: ensure `e+` / `e-` with no leading zeros in exponent.
    if let Some((mantissa, exp_str)) = ryu.split_once(['e', 'E']) {
        let exp: i32 = exp_str.parse().unwrap_or(0);
        let m = strip_trailing_dot_zero(mantissa);
        if exp >= 0 {
            return format!("{m}e+{exp}");
        }
        return format!("{m}e{exp}");
    }
    // Convert fixed string outside [1e-6, 1e21) to exponential form.
    let neg = n.is_sign_negative();
    let s = ryu.strip_prefix('-').unwrap_or(ryu);
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let digits: String = format!("{int_part}{frac_part}");
    let first_nonzero = digits.find(|c| c != '0').unwrap_or(0);
    let trimmed = digits
        .get(first_nonzero..)
        .unwrap_or("")
        .trim_end_matches('0');
    let exp: isize = (int_part.len() as isize) - (first_nonzero as isize) - 1;
    let sign = if neg { "-" } else { "" };
    let mut chars = trimmed.chars();
    let mantissa = match chars.next() {
        Some(first) if !chars.as_str().is_empty() => format!("{first}.{}", chars.as_str()),
        _ => trimmed.to_string(),
    };
    if exp >= 0 {
        format!("{sign}{mantissa}e+{exp}")
    } else {
        format!("{sign}{mantissa}e{exp}")
    }
}

fn strip_trailing_dot_zero(s: &str) -> String {
    if let Some(int_part) = s.strip_suffix(".0") {
        int_part.to_string()
    } else {
        s.to_string()
    }
}

fn expand_if_exponential(s: &str) -> Option<String> {
    let (mantissa, exp_str) = s.split_once(['e', 'E'])?;
    let exp: isize = exp_str.parse().ok()?;
    let (neg, unsigned) = match mantissa.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, mantissa),
    };
    let (int_part, frac_part) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let digits = format!("{int_part}{frac_part}");
    let decimal_pos = (int_part.len() as isize) + exp;
    let sign = if neg { "-" } else { "" };
    if decimal_pos <= 0 {
        let zeros = "0".repeat((-decimal_pos) as usize);
        Some(format!("{sign}0.{zeros}{digits}"))
    } else if (decimal_pos as usize) >= digits.len() {
        let zeros = "0".repeat((decimal_pos as usize) - digits.len());
        Some(format!("{sign}{digits}{zeros}"))
    } else {
        let split = decimal_pos as usize;
        let (head, tail) = digits.split_at_checked(split)?;
        Some(format!("{sign}{head}.{tail}"))
    }
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), ContractError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = num.as_f64() {
                let formatted = format_js_number(f).ok_or_else(|| {
                    ContractError::known("REPOSITORY_INIT_CANONICAL_INVALID", None)
                })?;
                out.push_str(&formatted);
            } else {
                return Err(ContractError::known(
                    "REPOSITORY_INIT_CANONICAL_INVALID",
                    None,
                ));
            }
        }
        Value::String(s) => {
            let escaped = serde_json::to_string(s)
                .map_err(|_| ContractError::known("REPOSITORY_INIT_CANONICAL_INVALID", None))?;
            out.push_str(&escaped);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_by(|a, b| compare_utf16(a, b));
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let escaped_key = serde_json::to_string(key)
                    .map_err(|_| ContractError::known("REPOSITORY_INIT_CANONICAL_INVALID", None))?;
                out.push_str(&escaped_key);
                out.push(':');
                if let Some(val) = map.get(*key) {
                    write_canonical(val, out)?;
                }
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Canonicalize a JSON value identically to `initCanonicalize` (`src/contracts/index.ts:3149`).
pub fn canonicalize_value(value: &Value) -> Result<String, ContractError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

/// Compute `sha256:<64-hex>` of raw bytes.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Compute `sha256:<64-hex>` of the canonical JSON serialization of `value`.
pub fn sha256_canonical(value: &Value) -> Result<String, ContractError> {
    let canonical = canonicalize_value(value)?;
    Ok(sha256_bytes(canonical.as_bytes()))
}
