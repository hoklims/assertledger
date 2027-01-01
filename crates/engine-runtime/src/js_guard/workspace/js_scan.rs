use oxc_span::Span;

use super::astro::{skip_astro_jsx_element, starts_astro_jsx_tag};

pub(super) const MAX_SFC_TEMPLATE_NESTING: usize = 128;

pub(super) fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

pub(super) fn skip_ascii_ws_and_slash(bytes: &[u8], mut i: usize) -> usize {
    while bytes
        .get(i)
        .is_some_and(|&b| b.is_ascii_whitespace() || b == b'/')
    {
        i += 1;
    }
    i
}

pub(super) fn starts_with_bytes_at(bytes: &[u8], i: usize, needle: &[u8]) -> bool {
    bytes.get(i..).is_some_and(|rest| rest.starts_with(needle))
}

pub(super) fn span_trimmed(src: &str, span: Span) -> Result<&str, ()> {
    src.get(span.start as usize..span.end as usize)
        .map(str::trim)
        .ok_or(())
}

pub(super) fn skip_ws_and_html_comments(src: &str, mut look: usize) -> Result<usize, ()> {
    let bytes = src.as_bytes();
    while look < bytes.len() {
        if let Some(ch) = src.get(look..).and_then(|s| s.chars().next())
            && (ch.is_whitespace() || ch == '\u{FEFF}')
        {
            look += ch.len_utf8();
            continue;
        }
        if starts_with_bytes_at(bytes, look, b"<!--") {
            let after = look + 4;
            let end_rel = src.get(after..).and_then(|s| s.find("-->")).ok_or(())?;
            look = after + end_rel + 3;
            continue;
        }
        break;
    }
    Ok(look)
}

/// Returns the UTF-8 byte length of an ECMAScript `LineTerminator` starting at `bytes[i]`:
/// LF (`\n`), CR (`\r`), U+2028 Line Separator (`0xE2 0x80 0xA8`), or U+2029 Paragraph Separator
/// (`0xE2 0x80 0xA9`).
pub(super) fn es_line_terminator_len(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if matches!(b, b'\n' | b'\r') {
        return Some(1);
    }
    if b == 0xE2 && bytes.get(i + 1) == Some(&0x80) && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9))
    {
        return Some(3);
    }
    None
}

pub(super) fn slice_has_es_line_terminator(bytes: &[u8]) -> bool {
    (0..bytes.len()).any(|i| es_line_terminator_len(bytes, i).is_some())
}

fn skip_js_regex_literal(bytes: &[u8], start: usize) -> Result<usize, ()> {
    let mut j = start + 1;
    let mut in_class = false;
    while let Some(&c) = bytes.get(j) {
        if es_line_terminator_len(bytes, j).is_some() {
            return Err(());
        }
        if c == b'\\' {
            if j + 1 >= bytes.len() || es_line_terminator_len(bytes, j + 1).is_some() {
                return Err(());
            }
            j += 2;
            continue;
        }
        if c == b'[' {
            in_class = true;
        } else if c == b']' {
            in_class = false;
        } else if c == b'/' && !in_class {
            j += 1;
            while bytes.get(j).is_some_and(u8::is_ascii_alphabetic) {
                j += 1;
            }
            return Ok(j);
        }
        j += 1;
    }
    Err(())
}

fn skip_js_quoted_string(bytes: &[u8], start: usize, quote: u8) -> Result<usize, ()> {
    let mut j = start + 1;
    while let Some(&c) = bytes.get(j) {
        if c == b'\\' {
            if j + 1 >= bytes.len() {
                return Err(());
            }
            j += 2;
            continue;
        }
        if c == quote {
            return Ok(j + 1);
        }
        j += 1;
    }
    Err(())
}

fn skip_js_template_literal(
    src: &str,
    start: usize,
    allow_jsx: bool,
    nesting: usize,
) -> Result<usize, ()> {
    let bytes = src.as_bytes();
    let mut j = start + 1;
    while let Some(&c) = bytes.get(j) {
        if c == b'\\' {
            if j + 1 >= bytes.len() {
                return Err(());
            }
            j += 2;
            continue;
        }
        if c == b'$' && bytes.get(j + 1) == Some(&b'{') {
            let close = find_matching_brace_internal(src, j + 2, allow_jsx, nesting + 1)?;
            j = close + 1;
            continue;
        }
        if c == b'`' {
            return Ok(j + 1);
        }
        j += 1;
    }
    Err(())
}

/// Skips a JS string literal, template literal (including nested `${...}`), line/block comment,
/// or regular-expression literal starting at `bytes[i]`. Returns `Ok(Some(next_index))` if a
/// token was consumed, `Ok(None)` if `bytes[i]` is not one of those tokens, or `Err(())` if
/// the literal/comment is unclosed.
pub(super) fn skip_js_delimited_token(
    src: &str,
    i: usize,
    prev_was_value: bool,
    allow_jsx: bool,
    nesting: usize,
) -> Result<Option<usize>, ()> {
    let bytes = src.as_bytes();
    let Some(&b) = bytes.get(i) else {
        return Ok(None);
    };
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut j = i + 2;
        while j < bytes.len() && es_line_terminator_len(bytes, j).is_none() {
            j += 1;
        }
        return Ok(Some(j));
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        let mut j = i + 2;
        while let (Some(&c0), Some(&c1)) = (bytes.get(j), bytes.get(j + 1)) {
            if c0 == b'*' && c1 == b'/' {
                return Ok(Some(j + 2));
            }
            j += 1;
        }
        return Err(());
    }
    if b == b'/' && !prev_was_value {
        return skip_js_regex_literal(bytes, i).map(Some);
    }
    if b == b'\'' || b == b'"' {
        return skip_js_quoted_string(bytes, i, b).map(Some);
    }
    if b == b'`' {
        return skip_js_template_literal(src, i, allow_jsx, nesting).map(Some);
    }
    Ok(None)
}

pub(super) fn is_js_ident_continue(ch: char) -> bool {
    oxc_syntax::identifier::is_identifier_part(ch)
}

pub(super) fn consume_js_unicode_escape(src: &str, i: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
        return None;
    }
    if bytes.get(i + 2) == Some(&b'{') {
        let mut j = i + 3;
        while bytes.get(j).is_some_and(u8::is_ascii_hexdigit) {
            j += 1;
        }
        if j > i + 3 && bytes.get(j) == Some(&b'}') {
            return Some(j + 1);
        }
        return None;
    }
    if bytes
        .get(i + 2..i + 6)
        .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    {
        return Some(i + 6);
    }
    None
}

fn consume_js_ident_tail(src: &str, mut end: usize) -> usize {
    while end < src.len() {
        if let Some(esc_end) = consume_js_unicode_escape(src, end) {
            end = esc_end;
            continue;
        }
        if let Some(next_ch) = src.get(end..).and_then(|s| s.chars().next())
            && is_js_ident_continue(next_ch)
        {
            end += next_ch.len_utf8();
            continue;
        }
        break;
    }
    end
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ParenKind {
    Normal,
    Control,
    ForHeader { saw_semicolon: bool },
}

#[derive(Default)]
pub(super) struct JsScanState {
    pub(super) prev_was_value: bool,
    /// Pending control-flow header paren (`if`, `while`, `for`, `with`, `switch`, `catch`, or
    /// `for await`) whose parenthesized header `(...)` is followed by a statement (where `/`
    /// begins a regex literal rather than division).
    expect_control_paren: Option<ParenKind>,
    /// True immediately after `=>` (so an immediately following `{` opens an arrow block body
    /// rather than an object literal).
    last_was_arrow: bool,
    /// True at statement start (after `;`, block `{`/`}`, control-flow `)`, or `else`/`do`/`try`/
    /// `finally`/`catch`) so `{` opens a statement block rather than an object literal.
    last_was_stmt_end: bool,
    /// True immediately after `async` in expression position so `async function() {}` is
    /// recognized as a function expression rather than a declaration.
    last_was_async_expr: bool,
    /// True immediately after a member-access `.` (or `?.`), preserved across whitespace and
    /// comments so `{obj. /* note */ in / 2}` still recognizes `in` as a property name.
    last_was_dot: bool,
    /// True immediately after `break` or `continue` on the same line (before any line terminator),
    /// so an optional label identifier (`break outer\n /re/`) ends the statement and leaves
    /// `prev_was_value = false` for a following regex literal.
    expect_jump_label: bool,
    /// True immediately after `return` or `yield` on the same line (before any line terminator),
    /// because ECMAScript `[no LineTerminator here]` ASI ends the statement on a line terminator
    /// so a following `{}` / `function` / `class` begins a new statement rather than an expression.
    expect_no_lt_operand: bool,
    /// True immediately after an identifier (or `default`) at statement start, so a following `:`
    /// ends a label / `default:` clause and preserves statement-start context for a following `{`.
    expect_label_colon: bool,
    /// True when an ECMAScript line terminator (`\n`, `\r`, U+2028, U+2029, or a multiline
    /// comment containing one) appeared since the previous non-comment token, so `[no LineTerminator
    /// here]` postfix operators (`++`, `--`, TS `!`) are classified as prefix operators instead.
    saw_line_terminator_since_token: bool,
    /// Stack of active `switch` `case <expr>:` headers as `(brace_depth, paren_depth, ternary_depth)`
    /// so each terminating `:` restores statement-start context for a following `{ ... }` block
    /// without nested `switch` statements clobbering an outer `case` header.
    case_clause_stack: Vec<(usize, usize, usize)>,
    /// True while scanning a TypeScript `as <Type>` or `satisfies <Type>` type expression,
    /// so `as const / 2` and closing `>` of `as Box<number> / 2` preserve value-token state.
    in_ts_type_assertion: bool,
    /// Angle-bracket nesting depth inside a TypeScript `as` / `satisfies` type expression.
    ts_type_angle_depth: usize,
    /// True immediately after a token that can introduce a TypeScript object type literal
    /// (`:`, `|`, `&`, `<`, `,`, `?`, `=`, `=>`, `extends`, `implements`, `is`, `keyof`,
    /// `readonly`, `asserts`, `infer`), so `{ ... }` inside a function/class return type or
    /// generic constraint does not consume `pending_expr_braces`.
    last_was_type_expr_prefix: bool,
    /// Stack of `(brace_depth, paren_depth)` frames where a `function` or `class` keyword
    /// appeared in expression position, so nested function/class expressions inside parameter
    /// defaults or `extends` clauses do not overwrite the enclosing expression's pending body `{`.
    pending_expr_braces: Vec<(usize, usize)>,
    /// Stack of open `(` frames distinguishing normal grouping, control headers, and `for` headers.
    paren_stack: Vec<ParenKind>,
    /// Stack of open `{` frames: `true` if closing `}` ends an expression (object literal or
    /// function/class expression) where a following `/` is division; `false` for statement blocks.
    brace_is_expr: Vec<bool>,
}

impl JsScanState {
    pub(super) fn new_statement() -> Self {
        Self {
            last_was_stmt_end: true,
            ..Self::default()
        }
    }

    fn clear_transient_flags(&mut self) {
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_stmt_end = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
    }

    fn clear_ts_type_step_flags(&mut self) {
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_stmt_end = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
    }

    pub(super) fn on_line_terminator(&mut self) {
        self.expect_jump_label = false;
        self.last_was_async_expr = false;
        self.saw_line_terminator_since_token = true;
        if std::mem::take(&mut self.expect_no_lt_operand) {
            self.prev_was_value = false;
            self.last_was_stmt_end = true;
        }
    }

    pub(super) fn on_delimited_token(&mut self, token: &[u8]) {
        let is_comment = token.first() == Some(&b'/') && matches!(token.get(1), Some(b'/' | b'*'));
        if is_comment {
            if slice_has_es_line_terminator(token) {
                self.on_line_terminator();
            }
        } else {
            self.on_value();
        }
    }

    fn on_token_kind(&mut self, prev_was_value: bool) {
        self.prev_was_value = prev_was_value;
        self.clear_transient_flags();
        if self.ts_type_angle_depth == 0 {
            self.in_ts_type_assertion = false;
        }
    }

    pub(super) fn on_value(&mut self) {
        self.on_token_kind(true);
    }

    pub(super) fn on_punct(&mut self) {
        self.on_token_kind(false);
    }

    fn on_dot(&mut self) {
        self.prev_was_value = false;
        self.clear_transient_flags();
        self.last_was_dot = true;
    }

    fn on_arrow(&mut self) {
        self.on_token_kind(false);
        self.last_was_arrow = true;
        self.last_was_type_expr_prefix = true;
    }

    fn on_semicolon(&mut self) {
        self.prev_was_value = false;
        self.clear_transient_flags();
        self.last_was_stmt_end = true;
        let cur_depth = (self.brace_is_expr.len(), self.paren_stack.len());
        while self
            .case_clause_stack
            .last()
            .is_some_and(|&(bd, pd, _)| (bd, pd) == cur_depth)
        {
            self.case_clause_stack.pop();
        }
        self.in_ts_type_assertion = false;
        self.ts_type_angle_depth = 0;
        if let Some(ParenKind::ForHeader { saw_semicolon }) = self.paren_stack.last_mut() {
            *saw_semicolon = true;
        }
        while self.pending_expr_braces.last().copied() == Some(cur_depth) {
            self.pending_expr_braces.pop();
        }
    }

    pub(super) fn on_open_paren(&mut self) {
        let kind = self
            .expect_control_paren
            .take()
            .unwrap_or(ParenKind::Normal);
        self.paren_stack.push(kind);
        self.prev_was_value = false;
        self.clear_transient_flags();
    }

    pub(super) fn on_close_paren(&mut self) {
        let kind = self.paren_stack.pop().unwrap_or(ParenKind::Normal);
        let is_ctrl = !matches!(kind, ParenKind::Normal);
        self.prev_was_value = !is_ctrl;
        self.clear_transient_flags();
        self.last_was_stmt_end = is_ctrl;
        let cur_pd = self.paren_stack.len();
        while self
            .case_clause_stack
            .last()
            .is_some_and(|&(_, pd, _)| pd > cur_pd)
        {
            self.case_clause_stack.pop();
        }
        while self
            .pending_expr_braces
            .last()
            .is_some_and(|&(_, pd)| pd > cur_pd)
        {
            self.pending_expr_braces.pop();
        }
    }

    pub(super) fn on_open_brace(&mut self) {
        let cur_depth = (self.brace_is_expr.len(), self.paren_stack.len());
        let is_expr_fn_or_class_body = !self.last_was_type_expr_prefix
            && self.pending_expr_braces.last().copied() == Some(cur_depth);
        if is_expr_fn_or_class_body {
            self.pending_expr_braces.pop();
        }
        let is_obj_literal = !is_expr_fn_or_class_body
            && !self.prev_was_value
            && !self.last_was_arrow
            && !self.last_was_stmt_end;
        self.brace_is_expr
            .push(is_obj_literal || is_expr_fn_or_class_body);
        self.prev_was_value = false;
        self.clear_transient_flags();
        self.last_was_stmt_end = !is_obj_literal;
    }

    pub(super) fn on_close_brace(&mut self) {
        let is_expr = self.brace_is_expr.pop().unwrap_or(false);
        self.prev_was_value = is_expr;
        self.clear_transient_flags();
        let cur_bd = self.brace_is_expr.len();
        while self
            .case_clause_stack
            .last()
            .is_some_and(|&(bd, _, _)| bd > cur_bd)
        {
            self.case_clause_stack.pop();
        }
        self.last_was_stmt_end = !is_expr;
        while self
            .pending_expr_braces
            .last()
            .is_some_and(|&(bd, _)| bd > cur_bd)
        {
            self.pending_expr_braces.pop();
        }
    }
}

#[derive(Default)]
pub(super) struct TopLevelDelimiterDepth {
    paren: usize,
    bracket: usize,
    brace: usize,
}

impl TopLevelDelimiterDepth {
    pub(super) fn is_top_level(&self) -> bool {
        self.paren == 0 && self.bracket == 0 && self.brace == 0
    }

    pub(super) fn step_delimiter(&mut self, b: u8, state: &mut JsScanState) -> bool {
        match b {
            b'(' => {
                self.paren += 1;
                state.on_open_paren();
                true
            }
            b')' => {
                self.paren = self.paren.saturating_sub(1);
                state.on_close_paren();
                true
            }
            b'[' => {
                self.bracket += 1;
                state.on_punct();
                true
            }
            b']' => {
                self.bracket = self.bracket.saturating_sub(1);
                state.on_value();
                true
            }
            b'{' => {
                self.brace += 1;
                state.on_open_brace();
                true
            }
            b'}' => {
                self.brace = self.brace.saturating_sub(1);
                state.on_close_brace();
                true
            }
            _ => false,
        }
    }
}

fn step_js_ts_type_punct(ch: char, rest: &str, i: usize, state: &mut JsScanState) -> Option<usize> {
    if ch == '<' && (state.in_ts_type_assertion || state.ts_type_angle_depth > 0) {
        state.ts_type_angle_depth += 1;
        state.prev_was_value = false;
        state.clear_ts_type_step_flags();
        state.last_was_type_expr_prefix = true;
        return Some(i + 1);
    }
    if ch == '>' && state.ts_type_angle_depth > 0 {
        state.ts_type_angle_depth -= 1;
        state.prev_was_value = state.ts_type_angle_depth == 0;
        state.clear_ts_type_step_flags();
        state.last_was_type_expr_prefix = false;
        return Some(i + 1);
    }
    if (ch == '|' || ch == '&') && (state.in_ts_type_assertion || state.ts_type_angle_depth > 0) {
        if rest.starts_with("||") || rest.starts_with("&&") {
            state.in_ts_type_assertion = false;
            state.ts_type_angle_depth = 0;
            state.on_punct();
            return Some(i + 2);
        }
        state.prev_was_value = false;
        state.clear_ts_type_step_flags();
        state.last_was_type_expr_prefix = true;
        return Some(i + 1);
    }
    None
}

fn step_js_operator_punct(
    ch: char,
    rest: &str,
    i: usize,
    state: &mut JsScanState,
) -> Option<usize> {
    if let Some(next) = step_js_ts_type_punct(ch, rest, i, state) {
        return Some(next);
    }
    match ch {
        '(' => {
            state.on_open_paren();
            Some(i + 1)
        }
        ')' => {
            state.on_close_paren();
            Some(i + 1)
        }
        '{' => {
            state.on_open_brace();
            Some(i + 1)
        }
        '}' => {
            state.on_close_brace();
            Some(i + 1)
        }
        ';' => {
            state.on_semicolon();
            Some(i + 1)
        }
        '=' if rest.starts_with("=>") => {
            state.on_arrow();
            Some(i + 2)
        }
        '?' => Some(step_js_question_mark(rest, i, state)),
        ':' => Some(step_js_colon(i, state)),
        ']' => {
            let keep_ts_type = state.in_ts_type_assertion;
            state.on_value();
            state.in_ts_type_assertion = keep_ts_type;
            Some(i + 1)
        }
        '!' => Some(step_js_bang(rest, i, state)),
        '+' | '-' if rest.starts_with("++") || rest.starts_with("--") => {
            if state.prev_was_value && !state.saw_line_terminator_since_token {
                state.on_value();
            } else {
                state.on_punct();
            }
            Some(i + 2)
        }
        _ => None,
    }
}

fn step_js_question_mark(rest: &str, i: usize, state: &mut JsScanState) -> usize {
    if rest.starts_with("??") {
        state.in_ts_type_assertion = false;
        state.ts_type_angle_depth = 0;
        state.on_punct();
        return i + 2;
    }
    if rest.starts_with("?.") {
        state.on_dot();
        return i + 2;
    }
    if !state.in_ts_type_assertion
        && state.ts_type_angle_depth == 0
        && let Some((bd, pd, td)) = state.case_clause_stack.last_mut()
        && (*bd, *pd) == (state.brace_is_expr.len(), state.paren_stack.len())
    {
        *td += 1;
    }
    state.on_punct();
    state.last_was_type_expr_prefix = true;
    i + 1
}

fn step_js_colon(i: usize, state: &mut JsScanState) -> usize {
    let is_label = std::mem::take(&mut state.expect_label_colon);
    let cur_bd = state.brace_is_expr.len();
    let cur_pd = state.paren_stack.len();
    let mut is_case_colon = false;
    if let Some((bd, pd, td)) = state.case_clause_stack.last_mut()
        && (*bd, *pd) == (cur_bd, cur_pd)
    {
        if *td == 0 {
            is_case_colon = true;
            state.case_clause_stack.pop();
        } else {
            *td -= 1;
        }
    }
    state.on_punct();
    if is_label || is_case_colon {
        state.last_was_stmt_end = true;
    } else {
        state.last_was_type_expr_prefix = true;
    }
    i + 1
}

fn step_js_bang(rest: &str, i: usize, state: &mut JsScanState) -> usize {
    let had_lt = std::mem::take(&mut state.saw_line_terminator_since_token);
    state.clear_ts_type_step_flags();
    if rest.starts_with("!==") {
        state.prev_was_value = false;
        return i + 3;
    }
    if rest.starts_with("!=") {
        state.prev_was_value = false;
        return i + 2;
    }
    if had_lt {
        state.prev_was_value = false;
    }
    i + 1
}

fn step_js_number_literal(bytes: &[u8], i: usize, ch: char, state: &mut JsScanState) -> usize {
    let mut end = i;
    if ch == '0'
        && matches!(
            bytes.get(i + 1),
            Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O')
        )
    {
        end += 2;
        while bytes
            .get(end)
            .is_some_and(|&b| b.is_ascii_hexdigit() || b == b'_')
        {
            end += 1;
        }
        if bytes.get(end) == Some(&b'n') {
            end += 1;
        }
    } else {
        if ch == '.' {
            end += 1;
            while bytes
                .get(end)
                .is_some_and(|&b| b.is_ascii_digit() || b == b'_')
            {
                end += 1;
            }
        } else {
            while bytes
                .get(end)
                .is_some_and(|&b| b.is_ascii_digit() || b == b'_')
            {
                end += 1;
            }
            if bytes.get(end) == Some(&b'.') {
                end += 1;
                while bytes
                    .get(end)
                    .is_some_and(|&b| b.is_ascii_digit() || b == b'_')
                {
                    end += 1;
                }
            }
        }
        if matches!(bytes.get(end), Some(b'e' | b'E')) {
            let mut exp_end = end + 1;
            if matches!(bytes.get(exp_end), Some(b'+' | b'-')) {
                exp_end += 1;
            }
            let digits_start = exp_end;
            while bytes
                .get(exp_end)
                .is_some_and(|&b| b.is_ascii_digit() || b == b'_')
            {
                exp_end += 1;
            }
            if exp_end > digits_start {
                end = exp_end;
            }
        }
        if bytes.get(end) == Some(&b'n') {
            end += 1;
        }
    }
    state.on_value();
    end
}

fn step_js_private_ident(src: &str, i: usize, state: &mut JsScanState) -> usize {
    let after_hash = i + 1;
    let next_ident_end = consume_js_unicode_escape(src, after_hash).or_else(|| {
        src.get(after_hash..)
            .and_then(|s| s.chars().next())
            .filter(|c| is_js_ident_continue(*c))
            .map(|c| after_hash + c.len_utf8())
    });
    if let Some(start_end) = next_ident_end {
        let end = consume_js_ident_tail(src, start_end);
        state.on_value();
        return end;
    }
    state.on_punct();
    after_hash
}

fn step_js_identifier_word(word: &str, state: &mut JsScanState) {
    let preceded_by_dot = std::mem::take(&mut state.last_was_dot);
    let was_async_expr = std::mem::take(&mut state.last_was_async_expr);
    let was_jump_label = std::mem::take(&mut state.expect_jump_label);
    state.expect_no_lt_operand = false;
    let was_stmt_start = state.last_was_stmt_end;
    state.saw_line_terminator_since_token = false;
    state.last_was_type_expr_prefix = false;
    state.expect_label_colon = false;
    state.last_was_arrow = false;

    if !preceded_by_dot && step_js_control_keyword(word, was_stmt_start, was_jump_label, state) {
        return;
    }

    if !preceded_by_dot
        && matches!(word, "function" | "class")
        && ((!state.prev_was_value && !state.last_was_stmt_end)
            || (word == "function" && was_async_expr))
    {
        state
            .pending_expr_braces
            .push((state.brace_is_expr.len(), state.paren_stack.len()));
    }

    let keep_for_await = if !preceded_by_dot
        && matches!(
            state.expect_control_paren,
            Some(ParenKind::ForHeader { .. })
        )
        && word == "await"
    {
        state.expect_control_paren
    } else {
        None
    };
    let in_for_header_before_semi = matches!(
        state.paren_stack.last(),
        Some(ParenKind::ForHeader {
            saw_semicolon: false
        })
    );
    let is_for_of_operator =
        !preceded_by_dot && word == "of" && in_for_header_before_semi && state.prev_was_value;
    let is_for_let_decl =
        !preceded_by_dot && word == "let" && in_for_header_before_semi && !state.prev_was_value;
    state.expect_control_paren = keep_for_await;
    state.last_was_stmt_end = false;
    if !preceded_by_dot && word == "case" {
        state
            .case_clause_stack
            .push((state.brace_is_expr.len(), state.paren_stack.len(), 0));
    }
    state.prev_was_value = preceded_by_dot
        || !(is_for_of_operator || is_for_let_decl || is_js_prefix_operand_keyword(word));
    if !preceded_by_dot
        && matches!(
            word,
            "extends" | "implements" | "is" | "keyof" | "readonly" | "asserts" | "infer"
        )
    {
        state.last_was_type_expr_prefix = true;
    }
    if !preceded_by_dot && matches!(word, "return" | "yield") {
        state.expect_no_lt_operand = true;
    }
    if !preceded_by_dot && was_stmt_start && state.prev_was_value {
        state.expect_label_colon = true;
    }
}

fn step_js_control_keyword(
    word: &str,
    was_stmt_start: bool,
    was_jump_label: bool,
    state: &mut JsScanState,
) -> bool {
    if state.prev_was_value && matches!(word, "as" | "satisfies") && state.ts_type_angle_depth == 0
    {
        state.prev_was_value = false;
        state.expect_control_paren = None;
        state.last_was_stmt_end = false;
        state.in_ts_type_assertion = true;
        return true;
    }
    if state.in_ts_type_assertion && word == "const" {
        state.on_value();
        return true;
    }
    if matches!(word, "break" | "continue") {
        state.prev_was_value = false;
        state.expect_control_paren = None;
        state.last_was_stmt_end = true;
        state.expect_jump_label = true;
        return true;
    }
    if word == "debugger" || was_jump_label {
        state.prev_was_value = false;
        state.expect_control_paren = None;
        state.last_was_stmt_end = true;
        return true;
    }
    if matches!(word, "if" | "while" | "for" | "with" | "switch" | "catch") {
        state.prev_was_value = false;
        state.expect_control_paren = Some(if word == "for" {
            ParenKind::ForHeader {
                saw_semicolon: false,
            }
        } else {
            ParenKind::Control
        });
        state.last_was_stmt_end = word == "catch";
        return true;
    }
    if matches!(
        word,
        "else" | "do" | "try" | "finally" | "export" | "default"
    ) {
        state.prev_was_value = false;
        state.expect_control_paren = None;
        state.last_was_stmt_end = true;
        state.expect_label_colon = word == "default";
        return true;
    }
    if word == "async" {
        state.last_was_async_expr = !state.prev_was_value && !state.last_was_stmt_end;
        state.prev_was_value = true;
        state.expect_control_paren = None;
        state.last_was_stmt_end = false;
        state.expect_label_colon = was_stmt_start;
        return true;
    }
    false
}

fn is_js_prefix_operand_keyword(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "typeof"
            | "void"
            | "delete"
            | "throw"
            | "new"
            | "in"
            | "instanceof"
            | "extends"
            | "case"
            | "yield"
            | "await"
            | "else"
            | "do"
            | "var"
            | "const"
    )
}

pub(super) fn step_js_expr_token(src: &str, i: usize, state: &mut JsScanState) -> usize {
    let Some(rest) = src.get(i..) else {
        return i + 1;
    };
    let Some(ch) = rest.chars().next() else {
        return i + 1;
    };
    if ch.is_whitespace() || ch == '\u{FEFF}' {
        return i + ch.len_utf8();
    }
    if let Some(next) = step_js_operator_punct(ch, rest, i, state) {
        return next;
    }
    let bytes = src.as_bytes();
    if ch.is_ascii_digit() || (ch == '.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
        return step_js_number_literal(bytes, i, ch, state);
    }
    if ch == '.' {
        if rest.starts_with("...") {
            state.on_punct();
            return i + 3;
        }
        state.on_dot();
        return i + 1;
    }
    if ch == '#' {
        return step_js_private_ident(src, i, state);
    }
    if is_js_ident_continue(ch) || consume_js_unicode_escape(src, i).is_some() {
        let first_end = consume_js_unicode_escape(src, i).unwrap_or(i + ch.len_utf8());
        let end = consume_js_ident_tail(src, first_end);
        let word = src.get(i..end).unwrap_or("");
        step_js_identifier_word(word, state);
        return end;
    }
    state.on_punct();
    if matches!(ch, '|' | '&' | '<' | ',' | '=') {
        state.last_was_type_expr_prefix = true;
    }
    i + ch.len_utf8()
}

pub(super) fn find_matching_brace(src: &str, start: usize, allow_jsx: bool) -> Result<usize, ()> {
    find_matching_brace_internal(src, start, allow_jsx, 0)
}

enum SvelteBracePrefix {
    CloseTagEnd(usize),
    ResumeAt(usize),
}

fn skip_svelte_brace_tag_prefix(src: &str, start: usize) -> SvelteBracePrefix {
    let bytes = src.as_bytes();
    let trimmed_start = skip_ascii_ws(bytes, start);
    match bytes.get(trimmed_start) {
        Some(b'/') => {
            let mut k = trimmed_start + 1;
            while bytes.get(k).is_some_and(u8::is_ascii_alphabetic) {
                k += 1;
            }
            let after_ws = skip_ascii_ws(bytes, k);
            if k > trimmed_start + 1 && bytes.get(after_ws) == Some(&b'}') {
                return SvelteBracePrefix::CloseTagEnd(after_ws);
            }
        }
        Some(&sigil @ (b'#' | b':' | b'@')) => {
            let mut k = trimmed_start + 1;
            while bytes.get(k).is_some_and(u8::is_ascii_alphabetic) {
                k += 1;
            }
            let kw = src.get(trimmed_start + 1..k).unwrap_or("");
            let is_svelte_tag_kw = match sigil {
                b'#' => matches!(kw, "if" | "each" | "await" | "key" | "snippet"),
                b':' => matches!(kw, "else" | "then" | "catch"),
                b'@' => matches!(kw, "html" | "const" | "debug" | "render" | "attach"),
                _ => false,
            };
            if is_svelte_tag_kw {
                k = skip_ascii_ws(bytes, k);
                if sigil == b':'
                    && kw == "else"
                    && src.get(k..).is_some_and(|s| s.starts_with("if"))
                {
                    let after_if = k + 2;
                    if bytes
                        .get(after_if)
                        .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                    {
                        k = skip_ascii_ws(bytes, after_if);
                    }
                }
                return SvelteBracePrefix::ResumeAt(k);
            }
        }
        _ => {}
    }
    SvelteBracePrefix::ResumeAt(start)
}

fn skip_adjacent_astro_jsx_elements(
    src: &str,
    mut cur: usize,
    nesting: usize,
) -> Result<usize, ()> {
    let bytes = src.as_bytes();
    loop {
        cur = skip_astro_jsx_element(src, cur, nesting + 1)?;
        let look = skip_ws_and_html_comments(src, cur)?;
        if look < bytes.len() && starts_astro_jsx_tag(bytes, look) {
            cur = look;
            continue;
        }
        return Ok(cur);
    }
}

pub(super) fn find_matching_brace_internal(
    src: &str,
    start: usize,
    allow_jsx: bool,
    nesting: usize,
) -> Result<usize, ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let bytes = src.as_bytes();
    let mut i = if !allow_jsx && nesting == 0 {
        match skip_svelte_brace_tag_prefix(src, start) {
            SvelteBracePrefix::CloseTagEnd(end) => return Ok(end),
            SvelteBracePrefix::ResumeAt(next) => next,
        }
    } else {
        start
    };

    let mut depth = 1usize;
    let mut state = JsScanState::default();
    while let Some(&b) = bytes.get(i) {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if allow_jsx && starts_with_bytes_at(bytes, i, b"<!--") {
            let after = i + 4;
            let end_rel = src.get(after..).and_then(|s| s.find("-->")).ok_or(())?;
            i = after + end_rel + 3;
            continue;
        }
        if let Some(next) =
            skip_js_delimited_token(src, i, state.prev_was_value, allow_jsx, nesting)?
        {
            state.on_delimited_token(bytes.get(i..next).unwrap_or(&[]));
            i = next;
            continue;
        }
        if allow_jsx && !state.prev_was_value && starts_astro_jsx_tag(bytes, i) {
            i = skip_adjacent_astro_jsx_elements(src, i, nesting)?;
            state.on_value();
            continue;
        }
        if b == b'{' {
            depth += 1;
            state.on_open_brace();
            i += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Ok(i);
            }
            state.on_close_brace();
            i += 1;
        } else {
            i = step_js_expr_token(src, i, &mut state);
        }
    }
    Err(())
}

pub(super) fn is_comment_only_js(src: &str) -> bool {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if let Some(ch) = src.get(i..).and_then(|s| s.chars().next())
            && (ch.is_whitespace() || ch == '\u{FEFF}')
        {
            i += ch.len_utf8();
            continue;
        }
        if b == b'/' && matches!(bytes.get(i + 1), Some(b'/' | b'*')) {
            match skip_js_delimited_token(src, i, false, false, 0) {
                Ok(Some(next)) => {
                    i = next;
                    continue;
                }
                _ => return false,
            }
        }
        return false;
    }
    true
}

/// Splits `input` on the first top-level occurrence (outside strings, template literals,
/// comments, regex literals, parens, brackets, and braces) of `keyword` surrounded by ASCII
/// whitespace.
pub(super) fn split_top_level_keyword<'a>(
    input: &'a str,
    keyword: &str,
) -> Option<(&'a str, &'a str)> {
    let bytes = input.as_bytes();
    let kw = keyword.as_bytes();
    let mut i = 0usize;
    let mut depth = TopLevelDelimiterDepth::default();
    let mut state = JsScanState::default();

    while let Some(&b) = bytes.get(i) {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Ok(Some(next)) = skip_js_delimited_token(input, i, state.prev_was_value, false, 0) {
            state.on_delimited_token(bytes.get(i..next).unwrap_or(&[]));
            i = next;
            continue;
        }
        if depth.step_delimiter(b, &mut state) {
            i += 1;
            continue;
        }
        let preceded_by_ws = i
            .checked_sub(1)
            .and_then(|prev| bytes.get(prev))
            .is_some_and(u8::is_ascii_whitespace);
        let followed_by_boundary = bytes.get(i + kw.len()).is_none_or(u8::is_ascii_whitespace);
        if depth.is_top_level()
            && preceded_by_ws
            && starts_with_bytes_at(bytes, i, kw)
            && followed_by_boundary
        {
            return Some((input.get(..i)?, input.get(i + kw.len()..)?));
        }
        i = step_js_expr_token(input, i, &mut state);
    }
    None
}

/// Given `s` ending with `')'`, returns the byte index of its matching opening `'('`,
/// properly tracking nested parentheses, strings, template literals, comments, and regex literals.
pub(super) fn find_matching_open_paren(s: &str) -> Result<usize, ()> {
    let bytes = s.as_bytes();
    if !bytes.ends_with(b")") {
        return Err(());
    }
    let mut stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    let mut state = JsScanState::default();
    let mut matched_open: Option<usize> = None;
    while let Some(&b) = bytes.get(i) {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Some(next) = skip_js_delimited_token(s, i, state.prev_was_value, false, 0)? {
            state.on_delimited_token(bytes.get(i..next).unwrap_or(&[]));
            i = next;
            continue;
        }
        match b {
            b'(' => {
                stack.push(i);
                state.on_open_paren();
                i += 1;
            }
            b')' => {
                let open = stack.pop().ok_or(())?;
                if i + 1 == bytes.len() {
                    matched_open = Some(open);
                }
                state.on_close_paren();
                i += 1;
            }
            b'{' => {
                state.on_open_brace();
                i += 1;
            }
            b'}' => {
                state.on_close_brace();
                i += 1;
            }
            _ => {
                i = step_js_expr_token(s, i, &mut state);
            }
        }
    }
    if !stack.is_empty() {
        return Err(());
    }
    matched_open.ok_or(())
}
