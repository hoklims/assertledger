//! Pure-Rust `designatedBunConfig` port from `integrations/bun/driver.mjs`.

use crate::common::json_stringify_string;

const UNSUPPORTED_ERROR: &str = "BUNFIG_TEST_PRELOAD_UNSUPPORTED";

fn is_js_ws(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

fn trim_js_start(s: &str) -> &str {
    s.trim_start_matches(is_js_ws)
}

fn trim_js(s: &str) -> &str {
    s.trim_matches(is_js_ws)
}

/// Split `source` on `/\r?\n/u`, matching JS `String.prototype.split(/\r?\n/u)`.
fn split_crlf_lines(source: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut rest = source;
    while let Some((before, after)) = rest.split_once('\n') {
        lines.push(before.strip_suffix('\r').unwrap_or(before).to_string());
        rest = after;
    }
    lines.push(rest.to_string());
    lines
}

/// Matches `/^\s*\[/u`.
fn is_table_header(line: &str) -> bool {
    trim_js_start(line).starts_with('[')
}

/// Matches `/^\s*\[\s*test\s*\]\s*(?:#.*)?$/u`.
fn is_test_table_header(line: &str) -> bool {
    let Some(rest) = trim_js_start(line).strip_prefix('[') else {
        return false;
    };
    let Some(rest) = trim_js_start(rest).strip_prefix("test") else {
        return false;
    };
    let Some(rest) = trim_js_start(rest).strip_prefix(']') else {
        return false;
    };
    let rest = trim_js_start(rest);
    rest.is_empty() || rest.starts_with('#')
}

/// Matches `/^\s*\[\s*["']/u`.
fn starts_with_bracket_quote(line: &str) -> bool {
    let Some(rest) = trim_js_start(line).strip_prefix('[') else {
        return false;
    };
    let rest = trim_js_start(rest);
    rest.starts_with('"') || rest.starts_with('\'')
}

/// Matches `/^\s*#.*$/u`.
fn is_comment_only_line(line: &str) -> bool {
    trim_js_start(line).starts_with('#')
}

/// Matches `/^\s*preload\s*=(.*)$/u`.
fn match_test_preload(line: &str) -> Option<&str> {
    let rest = trim_js_start(line).strip_prefix("preload")?;
    trim_js_start(rest).strip_prefix('=')
}

fn strip_quoted_or_bare<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    if let Some(rest) = s
        .strip_prefix('"')
        .and_then(|r| r.strip_prefix(word))
        .and_then(|r| r.strip_prefix('"'))
    {
        return Some(rest);
    }
    if let Some(rest) = s
        .strip_prefix('\'')
        .and_then(|r| r.strip_prefix(word))
        .and_then(|r| r.strip_prefix('\''))
    {
        return Some(rest);
    }
    s.strip_prefix(word)
}

/// Matches `INDIRECT_TEST_PRELOAD`:
/// `/^\s*(?:(?:test|"test"|'test')\s*\.\s*(?:preload|"preload"|'preload')\s*=|["']?test["']?\s*=|\[\s*["']test["']\s*\]|["']preload["']\s*=)/u`
fn is_indirect_test_preload(line: &str) -> bool {
    let s = trim_js_start(line);

    // 1. (?:test|"test"|'test')\s*\.\s*(?:preload|"preload"|'preload')\s*=
    if let Some(after_test) = strip_quoted_or_bare(s, "test")
        && let Some(after_dot) = trim_js_start(after_test).strip_prefix('.')
        && let Some(after_preload) = strip_quoted_or_bare(trim_js_start(after_dot), "preload")
        && trim_js_start(after_preload).starts_with('=')
    {
        return true;
    }

    // 2. ["']?test["']?\s*=
    {
        let r = s
            .strip_prefix('"')
            .or_else(|| s.strip_prefix('\''))
            .unwrap_or(s);
        if let Some(r) = r.strip_prefix("test") {
            let r = r
                .strip_prefix('"')
                .or_else(|| r.strip_prefix('\''))
                .unwrap_or(r);
            if trim_js_start(r).starts_with('=') {
                return true;
            }
        }
    }

    // 3. \[\s*["']test["']\s*\]
    if let Some(r) = s.strip_prefix('[') {
        let r = trim_js_start(r);
        if let Some(r) = r.strip_prefix('"').or_else(|| r.strip_prefix('\''))
            && let Some(r) = r.strip_prefix("test")
            && let Some(r) = r.strip_prefix('"').or_else(|| r.strip_prefix('\''))
            && trim_js_start(r).starts_with(']')
        {
            return true;
        }
    }

    // 4. ["']preload["']\s*=
    if let Some(r) = s.strip_prefix('"').or_else(|| s.strip_prefix('\''))
        && let Some(r) = r.strip_prefix("preload")
        && let Some(r) = r.strip_prefix('"').or_else(|| r.strip_prefix('\''))
        && trim_js_start(r).starts_with('=')
    {
        return true;
    }

    false
}

/// Matches `/^"((?:[^"\\\p{Cc}]|\\["\\btnfr]|\\u[0-9A-Fa-f]{4})*)"/u` and decodes via JSON.
fn parse_basic_string(rest: &str) -> Option<(String, &str)> {
    let inner = rest.strip_prefix('"')?;
    let mut chars = inner.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '"' {
            let end = 1 + idx + 1;
            let (raw_quoted, after) = rest.split_at_checked(end)?;
            let decoded: String = serde_json::from_str(raw_quoted).ok()?;
            return Some((decoded, after));
        }
        if ch.is_control() {
            return None;
        }
        if ch == '\\' {
            let (_, esc) = chars.next()?;
            match esc {
                '"' | '\\' | 'b' | 't' | 'n' | 'f' | 'r' => {}
                'u' => {
                    for _ in 0..4 {
                        let (_, hex) = chars.next()?;
                        if !hex.is_ascii_hexdigit() {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
        }
    }
    None
}

/// Matches `/^'([^'\p{Cc}]*)'/u`.
fn parse_literal_string(rest: &str) -> Option<(String, &str)> {
    let after_open = rest.strip_prefix('\'')?;
    for (idx, ch) in after_open.char_indices() {
        if ch == '\'' {
            let (inner, after_quote) = after_open.split_at_checked(idx)?;
            let after = after_quote.strip_prefix('\'')?;
            return Some((inner.to_string(), after));
        }
        if ch.is_control() {
            return None;
        }
    }
    None
}

/// The strings of a one-line TOML array or string, or `None` when it is anything else.
fn parse_preload_value(raw: &str) -> Option<Vec<String>> {
    let mut rest = trim_js(raw);
    let mut strings = Vec::new();
    let array = if let Some(after) = rest.strip_prefix('[') {
        rest = trim_js_start(after);
        true
    } else {
        false
    };
    loop {
        if array && let Some(after) = rest.strip_prefix(']') {
            rest = after;
            break;
        }
        let (parsed_str, next_rest) =
            parse_basic_string(rest).or_else(|| parse_literal_string(rest))?;
        strings.push(parsed_str);
        rest = trim_js_start(next_rest);
        if !array {
            break;
        }
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = trim_js_start(after_comma);
        } else if !rest.starts_with(']') {
            return None;
        }
    }
    let trailing = trim_js_start(rest);
    if trailing.is_empty() || trailing.starts_with('#') {
        Some(strings)
    } else {
        None
    }
}

/// Port of `designatedBunConfig(source, preload)` (`integrations/bun/driver.mjs:354-401`).
pub fn designated_bun_config(source: Option<&str>, preload: &str) -> Result<String, String> {
    let entry = json_stringify_string(preload);
    let Some(source) = source else {
        return Ok(format!("[test]\npreload = [{entry}]\n"));
    };

    let mut lines = split_crlf_lines(source);
    let mut in_test = false;
    let mut header: Option<usize> = None;
    let mut assignment: Option<(usize, usize)> = None;
    let mut preloads: Vec<String> = Vec::new();

    let mut index = 0usize;
    while let Some(line) = lines.get(index) {
        if is_indirect_test_preload(line) {
            return Err(UNSUPPORTED_ERROR.to_string());
        }
        if is_table_header(line) {
            in_test = is_test_table_header(line);
            if in_test {
                if header.is_some() {
                    return Err(UNSUPPORTED_ERROR.to_string());
                }
                header = Some(index);
            }
            index += 1;
            continue;
        }
        let matched = if in_test {
            match_test_preload(line)
        } else {
            None
        };
        let Some(initial_value) = matched else {
            index += 1;
            continue;
        };
        if assignment.is_some() {
            return Err(UNSUPPORTED_ERROR.to_string());
        }

        let mut value = initial_value.to_string();
        let mut end = index;
        let mut parsed = parse_preload_value(&value);
        while parsed.is_none() && trim_js(&value).starts_with('[') {
            let Some(next_line) = lines.get(end + 1) else {
                break;
            };
            end += 1;
            if is_table_header(next_line) && !starts_with_bracket_quote(next_line) {
                break;
            }
            let stripped = if is_comment_only_line(next_line) {
                ""
            } else {
                next_line.as_str()
            };
            value = format!("{value} {stripped}");
            parsed = parse_preload_value(&value);
        }
        let Some(parsed_preloads) = parsed else {
            return Err(UNSUPPORTED_ERROR.to_string());
        };
        assignment = Some((index, end));
        preloads = parsed_preloads;
        index = end + 1;
    }

    let mut all_entries = Vec::with_capacity(preloads.len() + 1);
    all_entries.push(entry);
    for p in &preloads {
        all_entries.push(json_stringify_string(p));
    }
    let replacement = format!("preload = [{}]", all_entries.join(", "));

    if let Some((start, end)) = assignment {
        lines.splice(start..=end, std::iter::once(replacement));
    } else if let Some(h) = header {
        lines.insert(h + 1, replacement);
    } else {
        while lines.last().is_some_and(String::is_empty) {
            let _ = lines.pop();
        }
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push("[test]".to_string());
        lines.push(replacement);
    }

    let joined = lines.join("\n");
    let trimmed = joined.trim_end_matches('\n');
    Ok(format!("{trimmed}\n"))
}
