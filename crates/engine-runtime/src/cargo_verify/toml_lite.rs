#[derive(Default)]
struct TomlQuoteState {
    in_double: bool,
    in_single: bool,
    escape: bool,
}

impl TomlQuoteState {
    fn step(&mut self, ch: char) -> bool {
        if self.in_double {
            if self.escape {
                self.escape = false;
            } else if ch == '\\' {
                self.escape = true;
            } else if ch == '"' {
                self.in_double = false;
            }
            return true;
        }
        if self.in_single {
            if ch == '\'' {
                self.in_single = false;
            }
            return true;
        }
        match ch {
            '"' => {
                self.in_double = true;
                true
            }
            '\'' => {
                self.in_single = true;
                true
            }
            _ => false,
        }
    }
}

pub(super) fn strip_toml_comment(line: &str) -> &str {
    let mut quotes = TomlQuoteState::default();
    for (idx, ch) in line.char_indices() {
        if quotes.step(ch) {
            continue;
        }
        if ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

pub(super) fn split_toml_outside_quotes(input: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quotes = TomlQuoteState::default();
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    for (idx, ch) in input.char_indices() {
        if quotes.step(ch) {
            continue;
        }
        match ch {
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            c if c == delim && brace_depth == 0 && bracket_depth == 0 => {
                if let Some(part) = input.get(start..idx) {
                    parts.push(part);
                }
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    if let Some(tail) = input.get(start..) {
        parts.push(tail);
    }
    parts
}

pub(super) fn split_once_toml_outside_quotes(input: &str, delim: char) -> Option<(&str, &str)> {
    let mut quotes = TomlQuoteState::default();
    for (idx, ch) in input.char_indices() {
        if quotes.step(ch) {
            continue;
        }
        if ch == delim {
            return Some((input.get(..idx)?, input.get(idx + ch.len_utf8()..)?));
        }
    }
    None
}

pub(super) fn parse_toml_string_literal(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix("'''").and_then(|r| r.strip_suffix("'''")) {
        return Some(inner.to_string());
    }
    if let Some(inner) = s
        .strip_prefix("\"\"\"")
        .and_then(|r| r.strip_suffix("\"\"\""))
    {
        return Some(inner.to_string());
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let (inner, trailing) = rest.split_once('\'')?;
        if !trailing.trim().is_empty() {
            return None;
        }
        return Some(inner.to_string());
    }
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    let (_, esc) = chars.next()?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
                '"' => {
                    if !rest.get(idx + 1..)?.trim().is_empty() {
                        return None;
                    }
                    return Some(out);
                }
                other => out.push(other),
            }
        }
    }
    None
}

pub(super) fn normalize_toml_key_segment(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('"') || s.starts_with('\'') {
        let parsed = parse_toml_string_literal(s)?;
        if parsed.is_empty() {
            None
        } else {
            Some(parsed)
        }
    } else if s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(s.to_string())
    } else {
        None
    }
}

pub(super) fn parse_toml_key_path(raw: &str) -> Option<Vec<String>> {
    let parts = split_toml_outside_quotes(raw.trim(), '.');
    if parts.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(normalize_toml_key_segment(part)?);
    }
    Some(out)
}

pub(super) fn parse_toml_header(line: &str) -> Option<(bool, Vec<String>)> {
    let trimmed = line.trim();
    if let Some(inner) = trimmed
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
    {
        return Some((true, parse_toml_key_path(inner)?));
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Some((false, parse_toml_key_path(inner)?));
    }
    None
}

pub(super) fn parse_toml_inline_table_string(
    inline_table: &str,
    wanted_key: &str,
) -> Option<String> {
    let s = inline_table.trim();
    let inner = s.strip_prefix('{')?.strip_suffix('}')?;
    for entry in split_toml_outside_quotes(inner, ',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((k, v)) = split_once_toml_outside_quotes(entry, '=') else {
            continue;
        };
        if let Some(segs) = parse_toml_key_path(k)
            && segs.as_slice() == [wanted_key]
        {
            return parse_toml_string_literal(v);
        }
    }
    None
}
