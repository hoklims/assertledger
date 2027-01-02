//! Pure-Rust Python 3 lexical tokenizer and logical statement builder.
//!
//! Handles raw/byte/unicode/format strings (single and triple quoted), string escape decoding,
//! f-string `{...}` embedded expression extraction, `#` comments, `\` explicit line continuations,
//! parenthesized multi-line expressions, `;`-separated statements, and NFKC compatibility
//! identifier flagging.

const MAX_FSTRING_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PyTokenKind {
    Ident,
    StringLit,
    FStringLit,
    Number,
    Op,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PyToken {
    pub(crate) kind: PyTokenKind,
    pub(crate) text: String,
    pub(crate) string_value: Option<String>,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct PyStatement {
    pub(crate) tokens: Vec<PyToken>,
    /// Tokens recursively extracted from `{...}` interpolations inside f-strings in this statement.
    pub(crate) embedded_exprs: Vec<Vec<PyToken>>,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct PyLexResult {
    pub(crate) statements: Vec<PyStatement>,
    pub(crate) has_nfkc_compat_ident: bool,
}

#[derive(Debug, Clone, Copy)]
struct StringPrefix {
    len: usize,
    is_raw: bool,
    is_fstring: bool,
}

struct LexState {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    paren_depth: usize,
    fstring_depth: usize,
    has_nfkc_compat_ident: bool,
    embedded_exprs: Vec<Vec<PyToken>>,
}

fn is_nfkc_compat_ident_char(ch: char) -> bool {
    let cp = ch as u32;
    cp == 0x017F
        || (0x2100..=0x214F).contains(&cp)
        || (0x2150..=0x218F).contains(&cp)
        || (0xFB00..=0xFFFD).contains(&cp)
        || (0x1D400..=0x1D7FF).contains(&cp)
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn match_string_prefix(chars: &[char], pos: usize) -> Option<StringPrefix> {
    let c0 = *chars.get(pos)?;
    if matches!(c0, '\'' | '"') {
        return Some(StringPrefix {
            len: 0,
            is_raw: false,
            is_fstring: false,
        });
    }
    let l0 = c0.to_ascii_lowercase();
    let c1 = *chars.get(pos + 1)?;
    if matches!(c1, '\'' | '"') && matches!(l0, 'r' | 'u' | 'b' | 'f') {
        return Some(StringPrefix {
            len: 1,
            is_raw: l0 == 'r',
            is_fstring: l0 == 'f',
        });
    }
    let l1 = c1.to_ascii_lowercase();
    let c2 = *chars.get(pos + 2)?;
    if matches!(c2, '\'' | '"')
        && matches!((l0, l1), ('r', 'b') | ('b', 'r') | ('r', 'f') | ('f', 'r'))
    {
        return Some(StringPrefix {
            len: 2,
            is_raw: true,
            is_fstring: l0 == 'f' || l1 == 'f',
        });
    }
    None
}

fn hex_value(ch: char) -> Option<u32> {
    ch.to_digit(16)
}

fn decode_hex_escape(chars: &[char], pos: usize, digits: usize) -> Option<(char, usize)> {
    let mut val = 0u32;
    for offset in 0..digits {
        let ch = *chars.get(pos + offset)?;
        val = (val << 4) | hex_value(ch)?;
    }
    let decoded = char::from_u32(val).unwrap_or('\u{FFFD}');
    Some((decoded, pos + digits))
}

fn decode_octal_escape(chars: &[char], pos: usize) -> (char, usize) {
    let mut val = 0u32;
    let mut idx = pos;
    for _ in 0..3 {
        let Some(&ch) = chars.get(idx) else {
            break;
        };
        if ('0'..='7').contains(&ch) {
            val = (val << 3) | (ch as u32 - '0' as u32);
            idx += 1;
        } else {
            break;
        }
    }
    let decoded = char::from_u32(val & 0xFF).unwrap_or('\u{FFFD}');
    (decoded, idx)
}

fn decode_escape(chars: &[char], pos: usize, line: &mut usize, out: &mut String) -> usize {
    let Some(&esc) = chars.get(pos) else {
        return pos;
    };
    match esc {
        '\n' => {
            *line += 1;
            pos + 1
        }
        '\r' => {
            *line += 1;
            if chars.get(pos + 1) == Some(&'\n') {
                pos + 2
            } else {
                pos + 1
            }
        }
        '\\' => {
            out.push('\\');
            pos + 1
        }
        '\'' => {
            out.push('\'');
            pos + 1
        }
        '"' => {
            out.push('"');
            pos + 1
        }
        'a' => {
            out.push('\u{0007}');
            pos + 1
        }
        'b' => {
            out.push('\u{0008}');
            pos + 1
        }
        'f' => {
            out.push('\u{000C}');
            pos + 1
        }
        'n' => {
            out.push('\n');
            pos + 1
        }
        'r' => {
            out.push('\r');
            pos + 1
        }
        't' => {
            out.push('\t');
            pos + 1
        }
        'v' => {
            out.push('\u{000B}');
            pos + 1
        }
        'x' => match decode_hex_escape(chars, pos + 1, 2) {
            Some((ch, next)) => {
                out.push(ch);
                next
            }
            None => {
                out.push('\\');
                out.push('x');
                pos + 1
            }
        },
        'u' => match decode_hex_escape(chars, pos + 1, 4) {
            Some((ch, next)) => {
                out.push(ch);
                next
            }
            None => {
                out.push('\\');
                out.push('u');
                pos + 1
            }
        },
        'U' => match decode_hex_escape(chars, pos + 1, 8) {
            Some((ch, next)) => {
                out.push(ch);
                next
            }
            None => {
                out.push('\\');
                out.push('U');
                pos + 1
            }
        },
        'N' if chars.get(pos + 1) == Some(&'{') => {
            let mut j = pos + 2;
            while let Some(&c) = chars.get(j) {
                j += 1;
                if c == '}' {
                    break;
                }
            }
            out.push('\u{FFFD}');
            j
        }
        '0'..='7' => {
            let (ch, next) = decode_octal_escape(chars, pos);
            out.push(ch);
            next
        }
        other => {
            out.push('\\');
            out.push(other);
            pos + 1
        }
    }
}

impl LexState {
    fn is_triple_quote_at(&self, pos: usize, quote: char) -> bool {
        self.chars.get(pos) == Some(&quote)
            && self.chars.get(pos + 1) == Some(&quote)
            && self.chars.get(pos + 2) == Some(&quote)
    }

    fn scan_plain_string(
        &mut self,
        prefix: StringPrefix,
        quote: char,
        is_triple: bool,
        start_line: usize,
    ) -> Result<PyToken, String> {
        let mut decoded = String::new();
        while let Some(&ch) = self.chars.get(self.pos) {
            if is_triple && self.is_triple_quote_at(self.pos, quote) {
                self.pos += 3;
                return Ok(PyToken {
                    kind: PyTokenKind::StringLit,
                    text: decoded.clone(),
                    string_value: Some(decoded),
                    start_line,
                    end_line: self.line,
                });
            }
            if !is_triple && ch == quote {
                self.pos += 1;
                return Ok(PyToken {
                    kind: PyTokenKind::StringLit,
                    text: decoded.clone(),
                    string_value: Some(decoded),
                    start_line,
                    end_line: self.line,
                });
            }
            if !is_triple && matches!(ch, '\n' | '\r') {
                return Err("UNTERMINATED_PYTHON_STRING".to_string());
            }
            if ch == '\\' {
                if prefix.is_raw {
                    decoded.push('\\');
                    self.pos += 1;
                    if let Some(&next) = self.chars.get(self.pos) {
                        if next == '\n' {
                            self.line += 1;
                        }
                        decoded.push(next);
                        self.pos += 1;
                    }
                } else {
                    self.pos =
                        decode_escape(&self.chars, self.pos + 1, &mut self.line, &mut decoded);
                }
                continue;
            }
            if ch == '\n' {
                self.line += 1;
            }
            decoded.push(ch);
            self.pos += 1;
        }
        Err("UNTERMINATED_PYTHON_STRING".to_string())
    }

    fn scan_fstring_brace_expr(&mut self) -> Result<(), String> {
        if self.fstring_depth >= MAX_FSTRING_DEPTH {
            return Err("FSTRING_NESTING_TOO_DEEP".to_string());
        }
        let expr_start_line = self.line;
        let mut expr_buf = String::new();
        let mut depth = 1usize;
        let mut in_quote: Option<(char, bool)> = None;

        while let Some(&ch) = self.chars.get(self.pos) {
            if let Some((q, triple)) = in_quote {
                expr_buf.push(ch);
                self.pos += 1;
                if ch == '\n' {
                    self.line += 1;
                } else if ch == '\\'
                    && let Some(&next) = self.chars.get(self.pos)
                {
                    if next == '\n' {
                        self.line += 1;
                    }
                    expr_buf.push(next);
                    self.pos += 1;
                } else if triple
                    && ch == q
                    && self.chars.get(self.pos) == Some(&q)
                    && self.chars.get(self.pos + 1) == Some(&q)
                {
                    expr_buf.push(q);
                    expr_buf.push(q);
                    self.pos += 2;
                    in_quote = None;
                } else if !triple && ch == q {
                    in_quote = None;
                }
                continue;
            }
            if matches!(ch, '\'' | '"') {
                let triple = self.is_triple_quote_at(self.pos, ch);
                expr_buf.push(ch);
                self.pos += 1;
                if triple {
                    expr_buf.push(ch);
                    expr_buf.push(ch);
                    self.pos += 2;
                }
                in_quote = Some((ch, triple));
                continue;
            }
            if ch == '{' {
                depth += 1;
                expr_buf.push(ch);
                self.pos += 1;
                continue;
            }
            if ch == '}' {
                depth -= 1;
                self.pos += 1;
                if depth == 0 {
                    self.collect_fstring_expr_tokens(&expr_buf, expr_start_line)?;
                    return Ok(());
                }
                expr_buf.push(ch);
                continue;
            }
            if ch == '\n' {
                self.line += 1;
            }
            expr_buf.push(ch);
            self.pos += 1;
        }
        Err("UNTERMINATED_FSTRING_EXPR".to_string())
    }

    fn collect_fstring_expr_tokens(
        &mut self,
        expr_buf: &str,
        start_line: usize,
    ) -> Result<(), String> {
        let main_expr = strip_fstring_format_spec_and_conv(expr_buf);
        let sub = lex_with_depth(main_expr, start_line, self.fstring_depth + 1)?;
        self.has_nfkc_compat_ident |= sub.has_nfkc_compat_ident;
        for stmt in sub.statements {
            if !stmt.tokens.is_empty() {
                self.embedded_exprs.push(stmt.tokens);
            }
            self.embedded_exprs.extend(stmt.embedded_exprs);
        }
        if let Some(fmt_spec) = extract_fstring_format_spec(expr_buf) {
            self.collect_nested_format_spec_braces(fmt_spec, start_line)?;
        }
        Ok(())
    }

    fn collect_nested_format_spec_braces(
        &mut self,
        fmt_spec: &str,
        start_line: usize,
    ) -> Result<(), String> {
        let chars: Vec<char> = fmt_spec.chars().collect();
        let mut idx = 0usize;
        while let Some(&ch) = chars.get(idx) {
            if ch == '{' {
                let mut depth = 1usize;
                idx += 1;
                let mut inner = String::new();
                while let Some(&c) = chars.get(idx) {
                    idx += 1;
                    if c == '{' {
                        depth += 1;
                        inner.push(c);
                    } else if c == '}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        inner.push(c);
                    } else {
                        inner.push(c);
                    }
                }
                if !inner.is_empty() {
                    let sub = lex_with_depth(&inner, start_line, self.fstring_depth + 1)?;
                    self.has_nfkc_compat_ident |= sub.has_nfkc_compat_ident;
                    for stmt in sub.statements {
                        if !stmt.tokens.is_empty() {
                            self.embedded_exprs.push(stmt.tokens);
                        }
                        self.embedded_exprs.extend(stmt.embedded_exprs);
                    }
                }
            } else {
                idx += 1;
            }
        }
        Ok(())
    }

    fn scan_fstring(
        &mut self,
        prefix: StringPrefix,
        quote: char,
        is_triple: bool,
        start_line: usize,
    ) -> Result<PyToken, String> {
        while let Some(&ch) = self.chars.get(self.pos) {
            if is_triple && self.is_triple_quote_at(self.pos, quote) {
                self.pos += 3;
                return Ok(PyToken {
                    kind: PyTokenKind::FStringLit,
                    text: String::new(),
                    string_value: None,
                    start_line,
                    end_line: self.line,
                });
            }
            if !is_triple && ch == quote {
                self.pos += 1;
                return Ok(PyToken {
                    kind: PyTokenKind::FStringLit,
                    text: String::new(),
                    string_value: None,
                    start_line,
                    end_line: self.line,
                });
            }
            if !is_triple && matches!(ch, '\n' | '\r') {
                return Err("UNTERMINATED_PYTHON_FSTRING".to_string());
            }
            if ch == '\\' {
                self.pos += 1;
                if let Some(&next) = self.chars.get(self.pos) {
                    if next == '\n' {
                        self.line += 1;
                    }
                    if prefix.is_raw || !matches!(next, '\n' | '\r') {
                        self.pos += 1;
                    } else if next == '\r' && self.chars.get(self.pos + 1) == Some(&'\n') {
                        self.line += 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                continue;
            }
            if ch == '{' {
                if self.chars.get(self.pos + 1) == Some(&'{') {
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                self.scan_fstring_brace_expr()?;
                continue;
            }
            if ch == '}' && self.chars.get(self.pos + 1) == Some(&'}') {
                self.pos += 2;
                continue;
            }
            if ch == '\n' {
                self.line += 1;
            }
            self.pos += 1;
        }
        Err("UNTERMINATED_PYTHON_FSTRING".to_string())
    }

    fn scan_string(&mut self, prefix: StringPrefix) -> Result<PyToken, String> {
        let start_line = self.line;
        self.pos += prefix.len;
        let quote = *self
            .chars
            .get(self.pos)
            .ok_or_else(|| "UNEXPECTED_EOF_IN_STRING".to_string())?;
        let is_triple = self.is_triple_quote_at(self.pos, quote);
        self.pos += if is_triple { 3 } else { 1 };
        if prefix.is_fstring {
            self.scan_fstring(prefix, quote, is_triple, start_line)
        } else {
            self.scan_plain_string(prefix, quote, is_triple, start_line)
        }
    }

    fn scan_ident(&mut self) -> PyToken {
        let start_line = self.line;
        let mut text = String::new();
        while let Some(&ch) = self.chars.get(self.pos) {
            if is_ident_continue(ch) {
                if is_nfkc_compat_ident_char(ch) {
                    self.has_nfkc_compat_ident = true;
                }
                text.push(ch);
                self.pos += 1;
            } else {
                break;
            }
        }
        PyToken {
            kind: PyTokenKind::Ident,
            text,
            string_value: None,
            start_line,
            end_line: start_line,
        }
    }

    fn scan_number(&mut self) -> PyToken {
        let start_line = self.line;
        let mut text = String::new();
        while let Some(&ch) = self.chars.get(self.pos) {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
                text.push(ch);
                self.pos += 1;
            } else {
                break;
            }
        }
        PyToken {
            kind: PyTokenKind::Number,
            text,
            string_value: None,
            start_line,
            end_line: start_line,
        }
    }

    fn scan_operator(&mut self) -> PyToken {
        let start_line = self.line;
        let c0 = self.chars.get(self.pos).copied().unwrap_or(' ');
        let c1 = self.chars.get(self.pos + 1).copied();
        let c2 = self.chars.get(self.pos + 2).copied();

        let (op, len) = match (c0, c1, c2) {
            ('.', Some('.'), Some('.')) => ("...".to_string(), 3),
            ('*', Some('*'), Some('=')) => ("**=".to_string(), 3),
            ('/', Some('/'), Some('=')) => ("//=".to_string(), 3),
            ('<', Some('<'), Some('=')) => ("<<=".to_string(), 3),
            ('>', Some('>'), Some('=')) => (">>=".to_string(), 3),
            (':', Some('='), _) => (":=".to_string(), 2),
            ('=', Some('='), _) => ("==".to_string(), 2),
            ('!', Some('='), _) => ("!=".to_string(), 2),
            ('<', Some('='), _) => ("<=".to_string(), 2),
            ('>', Some('='), _) => (">=".to_string(), 2),
            ('*', Some('*'), _) => ("**".to_string(), 2),
            ('/', Some('/'), _) => ("//".to_string(), 2),
            ('<', Some('<'), _) => ("<<".to_string(), 2),
            ('>', Some('>'), _) => (">>".to_string(), 2),
            ('-', Some('>'), _) => ("->".to_string(), 2),
            ('+', Some('='), _) => ("+=".to_string(), 2),
            ('-', Some('='), _) => ("-=".to_string(), 2),
            ('*', Some('='), _) => ("*=".to_string(), 2),
            ('/', Some('='), _) => ("/=".to_string(), 2),
            ('%', Some('='), _) => ("%=".to_string(), 2),
            ('&', Some('='), _) => ("&=".to_string(), 2),
            ('|', Some('='), _) => ("|=".to_string(), 2),
            ('^', Some('='), _) => ("^=".to_string(), 2),
            ('@', Some('='), _) => ("@=".to_string(), 2),
            _ => (c0.to_string(), 1),
        };
        self.pos += len;
        if matches!(op.as_str(), "(" | "[" | "{") {
            self.paren_depth += 1;
        } else if matches!(op.as_str(), ")" | "]" | "}") {
            self.paren_depth = self.paren_depth.saturating_sub(1);
        }
        PyToken {
            kind: PyTokenKind::Op,
            text: op,
            string_value: None,
            start_line,
            end_line: start_line,
        }
    }

    fn skip_comment(&mut self) {
        while let Some(&ch) = self.chars.get(self.pos) {
            if matches!(ch, '\n' | '\r') {
                break;
            }
            self.pos += 1;
        }
    }

    fn skip_line_continuation(&mut self) -> Result<(), String> {
        self.pos += 1; // skip '\'
        while matches!(self.chars.get(self.pos), Some(' ' | '\t')) {
            self.pos += 1;
        }
        match self.chars.get(self.pos) {
            Some('\n') => {
                self.pos += 1;
                self.line += 1;
                Ok(())
            }
            Some('\r') => {
                self.pos += 1;
                if self.chars.get(self.pos) == Some(&'\n') {
                    self.pos += 1;
                }
                self.line += 1;
                Ok(())
            }
            _ => Err("INVALID_BACKSLASH_CONTINUATION".to_string()),
        }
    }
}

fn find_top_level_fstring_colon(expr: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = expr.char_indices().collect();
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut i = 0usize;
    while let Some(&(byte_idx, ch)) = chars.get(i) {
        if let Some(q) = in_quote {
            if ch == '\\' {
                i += 2;
                continue;
            }
            if ch == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, '\'' | '"') {
            in_quote = Some(ch);
            i += 1;
            continue;
        }
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && chars.get(i + 1).map(|(_, c)| *c) != Some('=') => {
                return Some(byte_idx);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_fstring_format_spec_and_conv(expr: &str) -> &str {
    let before_colon = match find_top_level_fstring_colon(expr) {
        Some(idx) => expr.get(..idx).unwrap_or(expr),
        None => expr,
    };
    let trimmed = before_colon.trim_end();
    let without_conv = trimmed
        .strip_suffix("!r")
        .or_else(|| trimmed.strip_suffix("!s"))
        .or_else(|| trimmed.strip_suffix("!a"))
        .unwrap_or(trimmed);
    without_conv.trim_end_matches('=').trim()
}

fn extract_fstring_format_spec(expr: &str) -> Option<&str> {
    let idx = find_top_level_fstring_colon(expr)?;
    expr.get(idx + 1..)
}

fn merge_adjacent_strings(raw_tokens: Vec<PyToken>) -> Vec<PyToken> {
    let mut merged: Vec<PyToken> = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        if tok.kind == PyTokenKind::StringLit
            && let Some(prev) = merged.last_mut()
            && prev.kind == PyTokenKind::StringLit
        {
            if let (Some(a), Some(b)) = (prev.string_value.as_mut(), tok.string_value.as_deref()) {
                a.push_str(b);
                prev.text.push_str(b);
            }
            prev.end_line = tok.end_line;
            continue;
        }
        merged.push(tok);
    }
    merged
}

fn push_statement(
    statements: &mut Vec<PyStatement>,
    raw_tokens: Vec<PyToken>,
    embedded_exprs: Vec<Vec<PyToken>>,
) {
    let tokens = merge_adjacent_strings(raw_tokens);
    if tokens.is_empty() && embedded_exprs.is_empty() {
        return;
    }
    let start_line = tokens.first().map_or(1, |t| t.start_line);
    let end_line = tokens.last().map_or(start_line, |t| t.end_line);
    statements.push(PyStatement {
        tokens,
        embedded_exprs,
        start_line,
        end_line,
    });
}

fn lex_with_depth(
    source: &str,
    base_line: usize,
    fstring_depth: usize,
) -> Result<PyLexResult, String> {
    let clean = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut state = LexState {
        chars: clean.chars().collect(),
        pos: 0,
        line: base_line,
        paren_depth: 0,
        fstring_depth,
        has_nfkc_compat_ident: false,
        embedded_exprs: Vec::new(),
    };
    let mut statements = Vec::new();
    let mut line_segments: Vec<(Vec<PyToken>, Vec<Vec<PyToken>>)> = Vec::new();
    let mut cur_tokens: Vec<PyToken> = Vec::new();

    while let Some(&ch) = state.chars.get(state.pos) {
        if matches!(ch, ' ' | '\t' | '\x0C') {
            state.pos += 1;
            continue;
        }
        if ch == '#' {
            state.skip_comment();
            continue;
        }
        if ch == '\\' {
            state.skip_line_continuation()?;
            continue;
        }
        if matches!(ch, '\n' | '\r') {
            state.pos += 1;
            if ch == '\r' && state.chars.get(state.pos) == Some(&'\n') {
                state.pos += 1;
            }
            state.line += 1;
            if state.paren_depth == 0 {
                let seg_embeds = std::mem::take(&mut state.embedded_exprs);
                if !cur_tokens.is_empty() || !seg_embeds.is_empty() {
                    line_segments.push((std::mem::take(&mut cur_tokens), seg_embeds));
                }
                for (seg_toks, embeds) in line_segments.drain(..) {
                    push_statement(&mut statements, seg_toks, embeds);
                }
            }
            continue;
        }
        if ch == ';' && state.paren_depth == 0 {
            state.pos += 1;
            let seg_embeds = std::mem::take(&mut state.embedded_exprs);
            if !cur_tokens.is_empty() || !seg_embeds.is_empty() {
                line_segments.push((std::mem::take(&mut cur_tokens), seg_embeds));
            }
            continue;
        }
        if let Some(prefix) = match_string_prefix(&state.chars, state.pos) {
            let tok = state.scan_string(prefix)?;
            cur_tokens.push(tok);
            continue;
        }
        if is_ident_start(ch) {
            cur_tokens.push(state.scan_ident());
            continue;
        }
        if ch.is_ascii_digit() {
            cur_tokens.push(state.scan_number());
            continue;
        }
        cur_tokens.push(state.scan_operator());
    }

    let final_embeds = std::mem::take(&mut state.embedded_exprs);
    if !cur_tokens.is_empty() || !final_embeds.is_empty() {
        line_segments.push((cur_tokens, final_embeds));
    }
    for (seg_toks, embeds) in line_segments {
        push_statement(&mut statements, seg_toks, embeds);
    }

    Ok(PyLexResult {
        statements,
        has_nfkc_compat_ident: state.has_nfkc_compat_ident,
    })
}

/// Tokenizes a Python 3 source file into logical statements (preserving multi-line spans
/// and extracting embedded f-string expressions).
pub(crate) fn lex_python_source(source: &str) -> Result<PyLexResult, String> {
    lex_with_depth(source, 1, 0)
}
