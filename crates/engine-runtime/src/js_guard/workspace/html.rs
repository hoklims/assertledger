use std::path::Path;

use oxc_allocator::Allocator;

use super::super::parse::{html_entities::decode_html_entities, parse_js_ts};
use super::js_scan::{
    MAX_SFC_TEMPLATE_NESTING, find_matching_brace, find_matching_brace_internal, skip_ascii_ws,
    skip_ascii_ws_and_slash, skip_js_delimited_token, split_top_level_keyword,
    starts_with_bytes_at,
};
use super::sfc::wrap_scoped_stmts;
use super::vue::normalize_vue_v_for_params;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SfcTagMode {
    Plain,
    Astro,
    Svelte,
}

pub(super) struct ScannedAttrHeader<'a> {
    pub(super) name: &'a str,
    pub(super) after_name: usize,
    pub(super) value_start: Option<usize>,
}

pub(super) fn scan_html_attr_header(attrs: &str, start: usize) -> ScannedAttrHeader<'_> {
    let bytes = attrs.as_bytes();
    let mut i = start;
    while bytes
        .get(i)
        .is_some_and(|&b| !b.is_ascii_whitespace() && b != b'=' && b != b'/')
    {
        i += 1;
    }
    let name = attrs.get(start..i).unwrap_or("");
    let after_name = skip_ascii_ws(bytes, i);
    if bytes.get(after_name) == Some(&b'=') {
        let value_start = skip_ascii_ws(bytes, after_name + 1);
        ScannedAttrHeader {
            name,
            after_name,
            value_start: Some(value_start),
        }
    } else {
        ScannedAttrHeader {
            name,
            after_name,
            value_start: None,
        }
    }
}

/// HTML5 ASCII whitespace (U+0009 TAB, U+000A LF, U+000C FF, U+000D CR, U+0020 SPACE).
/// Explicitly excludes U+000B (vertical tab), which HTML5/Vue/Svelte do NOT treat as tag whitespace.
pub(super) fn is_html_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)
}

/// Finds a real HTML5 end tag (e.g. `</script>` / `</script >` / `</script\f>`) starting at
/// `from`, enforcing HTML5 tag-name boundary delimiters and whitespace-only padding before `>`
/// so substrings like `</scriptx>`, `</script\x0b>`, or `</script foo\n if (x > 0)` inside
/// comments or strings never terminate the raw-text element prematurely.
pub(super) fn find_html_end_tag(
    lower: &str,
    from: usize,
    close_kw: &str,
) -> Result<(usize, usize), ()> {
    let bytes = lower.as_bytes();
    let mut scan = from;
    while scan < bytes.len() {
        let rel = lower.get(scan..).and_then(|s| s.find(close_kw)).ok_or(())?;
        let end_start = scan + rel;
        let mut after_kw = end_start + close_kw.len();
        while bytes.get(after_kw).is_some_and(|&b| is_html_whitespace(b)) {
            after_kw += 1;
        }
        if bytes.get(after_kw) != Some(&b'>') {
            scan = end_start + close_kw.len();
            continue;
        }
        return Ok((end_start, after_kw));
    }
    Err(())
}

fn is_executable_js_mime(mime: &str) -> bool {
    mime.is_empty()
        || matches!(
            mime,
            "module"
                | "application/ecmascript"
                | "application/javascript"
                | "application/x-ecmascript"
                | "application/x-javascript"
                | "text/ecmascript"
                | "text/javascript"
                | "text/javascript1.0"
                | "text/javascript1.1"
                | "text/javascript1.2"
                | "text/javascript1.3"
                | "text/javascript1.4"
                | "text/javascript1.5"
                | "text/jscript"
                | "text/livescript"
                | "text/x-ecmascript"
                | "text/x-javascript"
                | "text/typescript"
                | "application/typescript"
                | "text/jsx"
                | "text/tsx"
                | "text/babel"
        )
}

pub(super) fn script_type_is_non_executable_data(lower_attrs: &str) -> bool {
    let bytes = lower_attrs.as_bytes();
    let mut i = 0usize;
    let mut found_static_data_type = false;

    while i < bytes.len() {
        i = skip_ascii_ws_and_slash(bytes, i);
        let Some(&cur) = bytes.get(i) else {
            break;
        };
        if cur == b'{' {
            return false;
        }
        let header = scan_html_attr_header(lower_attrs, i);
        let Some(val_start) = header.value_start else {
            if header.name == "type" || header.name == ":type" || header.name.starts_with("v-bind")
            {
                return false;
            }
            i = header.after_name;
            continue;
        };
        let Some(&val_first) = bytes.get(val_start) else {
            return false;
        };

        let (val, is_dynamic, next_i) = if val_first == b'"' || val_first == b'\'' {
            let vstart = val_start + 1;
            let mut j = vstart;
            while bytes.get(j).is_some_and(|&b| b != val_first) {
                j += 1;
            }
            if j >= bytes.len() {
                return false;
            }
            let Some(v) = lower_attrs.get(vstart..j) else {
                return false;
            };
            (v, false, j + 1)
        } else if val_first == b'{' {
            let Ok(end) = find_matching_brace(lower_attrs, val_start + 1, false) else {
                return false;
            };
            let Some(v) = lower_attrs.get(val_start..=end) else {
                return false;
            };
            (v, true, end + 1)
        } else if val_first == b'`' {
            let Ok(Some(end)) = skip_js_delimited_token(lower_attrs, val_start, false, false, 0)
            else {
                return false;
            };
            let Some(v) = lower_attrs.get(val_start..end) else {
                return false;
            };
            (v, true, end)
        } else {
            let mut j = val_start;
            while bytes.get(j).is_some_and(|b| !b.is_ascii_whitespace()) {
                j += 1;
            }
            let Some(v) = lower_attrs.get(val_start..j) else {
                return false;
            };
            (v, false, j)
        };
        i = next_i;

        if header.name == ":type" || header.name == "v-bind:type" || header.name == "v-bind" {
            return false;
        }
        if header.name == "type" {
            if is_dynamic || val.contains('{') {
                return false;
            }
            let mime = val.split(';').next().unwrap_or("").trim();
            if is_executable_js_mime(mime) {
                return false;
            }
            found_static_data_type = true;
        }
    }

    found_static_data_type
}

pub(super) fn html_attr_value<'a>(lower_attrs: &'a str, name: &str) -> Option<&'a str> {
    let bytes = lower_attrs.as_bytes();
    let nb = name.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while let Some(&b) = bytes.get(i) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        let at_boundary = i == 0
            || i.checked_sub(1)
                .and_then(|prev| bytes.get(prev))
                .is_some_and(|&prev| prev.is_ascii_whitespace() || prev == b'/');
        if at_boundary && starts_with_bytes_at(bytes, i, nb) {
            let j = skip_ascii_ws(bytes, i + nb.len());
            if bytes.get(j) == Some(&b'=') {
                let vpos = skip_ascii_ws(bytes, j + 1);
                let &first = bytes.get(vpos)?;
                if first == b'"' || first == b'\'' {
                    let vstart = vpos + 1;
                    let vend = lower_attrs.get(vstart..)?.find(first as char)? + vstart;
                    return lower_attrs.get(vstart..vend);
                }
                let mut end = vpos;
                while bytes.get(end).is_some_and(|c| !c.is_ascii_whitespace()) {
                    end += 1;
                }
                return lower_attrs.get(vpos..end);
            }
        }
        if b == b'=' {
            i = skip_ascii_ws(bytes, i + 1);
            if let Some(&q @ (b'"' | b'\'')) = bytes.get(i) {
                quote = Some(q);
                i += 1;
            } else {
                while bytes.get(i).is_some_and(|c| !c.is_ascii_whitespace()) {
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }
    None
}

pub(super) fn html_attrs_has_name(lower_attrs: &str, name: &str) -> bool {
    html_attrs_has_name_mode(lower_attrs, name, SfcTagMode::Plain)
}

pub(super) fn html_attrs_has_name_mode(lower_attrs: &str, name: &str, mode: SfcTagMode) -> bool {
    let bytes = lower_attrs.as_bytes();
    let nb = name.as_bytes();
    let allow_jsx = mode == SfcTagMode::Astro;
    let svelte_quoted = mode == SfcTagMode::Svelte;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while let Some(&b) = bytes.get(i) {
        if let Some(q) = quote {
            if svelte_quoted
                && b == b'{'
                && let Ok(end) = find_matching_brace(lower_attrs, i + 1, false)
            {
                i = end + 1;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if mode != SfcTagMode::Plain
            && b == b'{'
            && let Ok(end) = find_matching_brace(lower_attrs, i + 1, allow_jsx)
        {
            i = end + 1;
            continue;
        }
        if allow_jsx
            && b == b'`'
            && let Ok(Some(end)) = skip_js_delimited_token(lower_attrs, i, false, true, 0)
        {
            i = end;
            continue;
        }
        let at_boundary = i == 0
            || i.checked_sub(1)
                .and_then(|prev| bytes.get(prev))
                .is_some_and(|&prev| prev.is_ascii_whitespace() || prev == b'/');
        if at_boundary && starts_with_bytes_at(bytes, i, nb) {
            let after = i + nb.len();
            if bytes
                .get(after)
                .is_none_or(|&c| c.is_ascii_whitespace() || c == b'=' || c == b'/')
            {
                return true;
            }
        }
        if b == b'=' {
            i = skip_ascii_ws(bytes, i + 1);
            if let Some(&q @ (b'"' | b'\'')) = bytes.get(i) {
                quote = Some(q);
                i += 1;
            } else if mode != SfcTagMode::Plain
                && bytes.get(i) == Some(&b'{')
                && let Ok(end) = find_matching_brace(lower_attrs, i + 1, allow_jsx)
            {
                i = end + 1;
            } else if allow_jsx
                && bytes.get(i) == Some(&b'`')
                && let Ok(Some(end)) = skip_js_delimited_token(lower_attrs, i, false, true, 0)
            {
                i = end;
            } else {
                while bytes.get(i).is_some_and(|c| !c.is_ascii_whitespace()) {
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

/// Native HTML void elements (lowercase only, so capitalized framework components like
/// `<Input>child</Input>` or `<Link>Home</Link>` are never misclassified as void tags).
pub(super) fn is_html_void_tag(tag_name: &str) -> bool {
    matches!(
        tag_name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

pub(super) fn is_html_optional_end_tag(tag_lower: &str) -> bool {
    matches!(
        tag_lower,
        "li" | "dt"
            | "dd"
            | "p"
            | "option"
            | "optgroup"
            | "tr"
            | "td"
            | "th"
            | "thead"
            | "tbody"
            | "tfoot"
            | "colgroup"
            | "rt"
            | "rp"
            | "head"
            | "body"
            | "html"
    )
}

pub(super) fn auto_close_html_optional_on_open(stack: &mut Vec<String>, child_lower: &str) {
    while let Some(top) = stack.last().map(String::as_str) {
        let should_pop = match child_lower {
            "li" => top == "li",
            "dt" | "dd" => matches!(top, "dt" | "dd"),
            "option" => top == "option",
            "optgroup" => matches!(top, "option" | "optgroup"),
            "td" | "th" => matches!(top, "td" | "th"),
            "tr" => matches!(top, "td" | "th" | "tr"),
            "thead" | "tbody" | "tfoot" => {
                matches!(
                    top,
                    "td" | "th" | "tr" | "thead" | "tbody" | "tfoot" | "colgroup"
                )
            }
            "rt" | "rp" => matches!(top, "rt" | "rp"),
            "p" | "address" | "article" | "aside" | "blockquote" | "details" | "dialog" | "div"
            | "dl" | "fieldset" | "figcaption" | "figure" | "footer" | "form" | "h1" | "h2"
            | "h3" | "h4" | "h5" | "h6" | "header" | "hgroup" | "hr" | "main" | "menu" | "nav"
            | "ol" | "pre" | "search" | "section" | "table" | "ul" => top == "p",
            _ => false,
        };
        if should_pop {
            stack.pop();
        } else {
            break;
        }
    }
}

pub(super) fn find_html_tag_end(src: &str, start: usize) -> Result<usize, ()> {
    find_html_tag_end_mode(src, start, SfcTagMode::Plain)
}

pub(super) fn find_html_tag_end_mode(
    src: &str,
    start: usize,
    mode: SfcTagMode,
) -> Result<usize, ()> {
    find_html_tag_end_internal(src, start, mode, 0)
}

pub(super) fn find_html_tag_end_internal(
    src: &str,
    start: usize,
    mode: SfcTagMode,
    nesting: usize,
) -> Result<usize, ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let allow_jsx = mode == SfcTagMode::Astro;
    let svelte_quoted_braces = mode == SfcTagMode::Svelte;
    let allow_brace_exprs = mode != SfcTagMode::Plain;
    let bytes = src.as_bytes();
    let mut i = start;
    let mut quote: Option<u8> = None;
    while let Some(&b) = bytes.get(i) {
        if let Some(q) = quote {
            if svelte_quoted_braces && b == b'{' {
                let close = find_matching_brace_internal(src, i + 1, false, nesting + 1)?;
                i = close + 1;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if allow_jsx && b == b'`' {
            let next = skip_js_delimited_token(src, i, false, true, nesting + 1)?.ok_or(())?;
            i = next;
            continue;
        }
        if allow_brace_exprs && b == b'{' {
            let close = find_matching_brace_internal(src, i + 1, allow_jsx, nesting + 1)?;
            i = close + 1;
            continue;
        }
        if b == b'>' {
            return Ok(i);
        }
        i += 1;
    }
    Err(())
}

pub(super) fn is_known_html_event_handler_attr(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "onabort"
            | "onafterprint"
            | "onanimationcancel"
            | "onanimationend"
            | "onanimationiteration"
            | "onanimationstart"
            | "onauxclick"
            | "onbeforeinput"
            | "onbeforematch"
            | "onbeforeprint"
            | "onbeforetoggle"
            | "onbeforeunload"
            | "onblur"
            | "oncancel"
            | "oncanplay"
            | "oncanplaythrough"
            | "onchange"
            | "onclick"
            | "onclose"
            | "oncompositionend"
            | "oncompositionstart"
            | "oncompositionupdate"
            | "oncontextlost"
            | "oncontextmenu"
            | "oncontextrestored"
            | "oncopy"
            | "oncuechange"
            | "oncut"
            | "ondblclick"
            | "ondrag"
            | "ondragend"
            | "ondragenter"
            | "ondragleave"
            | "ondragover"
            | "ondragstart"
            | "ondrop"
            | "ondurationchange"
            | "onemptied"
            | "onended"
            | "onerror"
            | "onfocus"
            | "onfocusin"
            | "onfocusout"
            | "onformdata"
            | "ongotpointercapture"
            | "onhashchange"
            | "oninput"
            | "oninvalid"
            | "onkeydown"
            | "onkeypress"
            | "onkeyup"
            | "onlanguagechange"
            | "onload"
            | "onloadeddata"
            | "onloadedmetadata"
            | "onloadstart"
            | "onlostpointercapture"
            | "onmessage"
            | "onmessageerror"
            | "onmousedown"
            | "onmouseenter"
            | "onmouseleave"
            | "onmousemove"
            | "onmouseout"
            | "onmouseover"
            | "onmouseup"
            | "onoffline"
            | "ononline"
            | "onpagehide"
            | "onpageshow"
            | "onpaste"
            | "onpause"
            | "onplay"
            | "onplaying"
            | "onpointercancel"
            | "onpointerdown"
            | "onpointerenter"
            | "onpointerleave"
            | "onpointermove"
            | "onpointerout"
            | "onpointerover"
            | "onpointerup"
            | "onpopstate"
            | "onprogress"
            | "onratechange"
            | "onrejectionhandled"
            | "onreset"
            | "onresize"
            | "onscroll"
            | "onscrollend"
            | "onsearch"
            | "onsecuritypolicyviolation"
            | "onseeked"
            | "onseeking"
            | "onselect"
            | "onslotchange"
            | "onstalled"
            | "onstorage"
            | "onsubmit"
            | "onsuspend"
            | "ontimeupdate"
            | "ontoggle"
            | "ontouchcancel"
            | "ontouchend"
            | "ontouchmove"
            | "ontouchstart"
            | "ontransitioncancel"
            | "ontransitionend"
            | "ontransitionrun"
            | "ontransitionstart"
            | "onunhandledrejection"
            | "onunload"
            | "onvolumechange"
            | "onwaiting"
            | "onwheel"
    )
}

#[derive(Default)]
pub(super) struct ExtractedTagDirectiveAttrs {
    pub(super) outer_stmts: Vec<String>,
    pub(super) scope_params: Vec<String>,
    pub(super) inner_stmts: Vec<String>,
}

pub(super) fn extract_tag_directive_attrs(
    attrs: &str,
    vue_mode: bool,
    is_html_element: bool,
    tag_mode: SfcTagMode,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let extracted = extract_tag_directive_attrs_scoped(attrs, vue_mode, is_html_element, tag_mode)?;
    for stmt in extracted.outer_stmts {
        blocks.push((stmt, "sfc_tpl.ts"));
    }
    if !extracted.scope_params.is_empty() {
        if let Some(wrapped) = wrap_scoped_stmts(&extracted.scope_params, extracted.inner_stmts) {
            blocks.push((wrapped, "sfc_tpl.ts"));
        }
    } else {
        for stmt in extracted.inner_stmts {
            blocks.push((stmt, "sfc_tpl.ts"));
        }
    }
    Ok(())
}

enum DirectiveAttrValue {
    Decoded(Option<String>, usize),
    SkipTo(usize),
}

fn read_directive_attr_value(
    attrs: &str,
    val_start: usize,
    tag_mode: SfcTagMode,
) -> Result<DirectiveAttrValue, ()> {
    let bytes = attrs.as_bytes();
    let allow_jsx = tag_mode == SfcTagMode::Astro;
    let svelte_quoted_braces = tag_mode == SfcTagMode::Svelte;
    let allow_brace_exprs = tag_mode != SfcTagMode::Plain;
    let first = *bytes.get(val_start).ok_or(())?;

    if first == b'"' || first == b'\'' {
        let mut i = val_start + 1;
        let vstart = i;
        let mut saw_svelte_brace = false;
        let mut svelte_static_template = String::new();
        let mut has_svelte_static_text = false;
        let mut chunk_start = i;
        while let Some(&c) = bytes.get(i) {
            if c == first {
                break;
            }
            if svelte_quoted_braces && c == b'{' {
                let before = attrs.get(chunk_start..i).ok_or(())?;
                if !before.trim().is_empty() {
                    has_svelte_static_text = true;
                }
                svelte_static_template.push_str(before);
                svelte_static_template.push('0');
                saw_svelte_brace = true;
                let end = find_matching_brace(attrs, i + 1, false)?;
                i = end + 1;
                chunk_start = i;
                continue;
            }
            i += 1;
        }
        if i >= bytes.len() {
            return Err(());
        }
        let decoded = if saw_svelte_brace {
            let tail = attrs.get(chunk_start..i).ok_or(())?;
            if !tail.trim().is_empty() {
                has_svelte_static_text = true;
            }
            if has_svelte_static_text {
                svelte_static_template.push_str(tail);
                Some(decode_html_entities(&svelte_static_template, true))
            } else {
                None
            }
        } else {
            Some(decode_html_entities(attrs.get(vstart..i).ok_or(())?, true))
        };
        return Ok(DirectiveAttrValue::Decoded(decoded, i + 1));
    }
    if allow_brace_exprs && first == b'{' {
        let end = find_matching_brace(attrs, val_start + 1, allow_jsx)?;
        return Ok(DirectiveAttrValue::SkipTo(end + 1));
    }
    if allow_jsx && first == b'`' {
        let end = skip_js_delimited_token(attrs, val_start, false, true, 0)?.ok_or(())?;
        return Ok(DirectiveAttrValue::SkipTo(end));
    }
    let mut i = val_start;
    while bytes.get(i).is_some_and(|c| !c.is_ascii_whitespace()) {
        i += 1;
    }
    let decoded = decode_html_entities(attrs.get(val_start..i).ok_or(())?, true);
    Ok(DirectiveAttrValue::Decoded(Some(decoded), i))
}

fn extract_vue_dynamic_arg_expr(attr_name: &str, lower_name: &str) -> Result<Option<String>, ()> {
    let is_vue_directive = attr_name.starts_with(':')
        || attr_name.starts_with('@')
        || attr_name.starts_with('#')
        || attr_name.starts_with('.')
        || lower_name.starts_with("v-");
    if !is_vue_directive {
        return Ok(None);
    }
    let Some(lb) = attr_name.find('[') else {
        return Ok(None);
    };
    let ab = attr_name.as_bytes();
    let mut depth = 1usize;
    let mut j = lb + 1;
    let mut q: Option<u8> = None;
    let mut close_idx: Option<usize> = None;
    while let Some(&c) = ab.get(j) {
        if let Some(quote) = q {
            if c == b'\\' {
                j = (j + 2).min(ab.len());
                continue;
            }
            if c == quote {
                q = None;
            }
            j += 1;
            continue;
        }
        if c == b'\'' || c == b'"' {
            q = Some(c);
        } else if c == b'[' {
            depth += 1;
        } else if c == b']' {
            depth -= 1;
            if depth == 0 {
                close_idx = Some(j);
                break;
            }
        }
        j += 1;
    }
    let rb = close_idx.ok_or(())?;
    let dyn_arg = attr_name.get(lb + 1..rb).ok_or(())?.trim();
    if dyn_arg.is_empty() {
        Ok(None)
    } else {
        Ok(Some(format!("void (\n{dyn_arg}\n);")))
    }
}

#[derive(Default)]
struct DirectiveAttrAccum {
    loop_scope_params: Vec<String>,
    slot_scope_params: Vec<String>,
    out: ExtractedTagDirectiveAttrs,
}

fn classify_directive_attr_value(
    attr_name: &str,
    lower_name: &str,
    trimmed: &str,
    vue_mode: bool,
    is_html_element: bool,
    accum: &mut DirectiveAttrAccum,
) -> Result<(), ()> {
    let is_dom_event = is_html_element && is_known_html_event_handler_attr(lower_name);
    if !vue_mode {
        if is_dom_event {
            accum
                .out
                .inner_stmts
                .push(format!("(() => {{\n{trimmed}\n}})();"));
        }
        return Ok(());
    }
    if lower_name == "v-for" {
        let (lhs, rhs) = split_top_level_keyword(trimmed, "in")
            .or_else(|| split_top_level_keyword(trimmed, "of"))
            .ok_or(())?;
        let lhs_trim = lhs.trim();
        let lhs_params = lhs_trim
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(lhs_trim);
        if !lhs_params.trim().is_empty() {
            accum
                .loop_scope_params
                .push(normalize_vue_v_for_params(lhs_params));
        }
        accum
            .out
            .outer_stmts
            .push(format!("void (\n{}\n);", rhs.trim()));
    } else if attr_name.starts_with('#')
        || lower_name == "v-slot"
        || lower_name.starts_with("v-slot:")
    {
        accum.slot_scope_params.push(trimmed.to_string());
    } else if attr_name.starts_with('@') || lower_name.starts_with("v-on:") {
        let expr_block = format!("void (\n{trimmed}\n);");
        let allocator = Allocator::default();
        if parse_js_ts(&allocator, &expr_block, Some(Path::new("sfc_tpl.ts"))).is_ok() {
            accum.out.inner_stmts.push(expr_block);
        } else {
            accum
                .out
                .inner_stmts
                .push(format!("(() => {{\n{trimmed}\n}})();"));
        }
    } else if is_dom_event {
        accum
            .out
            .inner_stmts
            .push(format!("(() => {{\n{trimmed}\n}})();"));
    } else if attr_name.starts_with(':')
        || attr_name.starts_with('.')
        || lower_name.starts_with("v-")
    {
        accum.out.inner_stmts.push(format!("void (\n{trimmed}\n);"));
    }
    Ok(())
}

pub(super) fn extract_tag_directive_attrs_scoped(
    attrs: &str,
    vue_mode: bool,
    is_html_element: bool,
    tag_mode: SfcTagMode,
) -> Result<ExtractedTagDirectiveAttrs, ()> {
    let mut accum = DirectiveAttrAccum::default();
    let allow_jsx = tag_mode == SfcTagMode::Astro;
    let allow_brace_exprs = tag_mode != SfcTagMode::Plain;
    let bytes = attrs.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        i = skip_ascii_ws_and_slash(bytes, i);
        let Some(&cur) = bytes.get(i) else {
            break;
        };
        if allow_brace_exprs && cur == b'{' {
            let end = find_matching_brace(attrs, i + 1, allow_jsx)?;
            i = end + 1;
            continue;
        }
        let header = scan_html_attr_header(attrs, i);
        let raw_val = match header.value_start {
            Some(val_start) => match read_directive_attr_value(attrs, val_start, tag_mode)? {
                DirectiveAttrValue::Decoded(val, next_i) => {
                    i = next_i;
                    val
                }
                DirectiveAttrValue::SkipTo(next_i) => {
                    i = next_i;
                    continue;
                }
            },
            None => {
                i = header.after_name;
                None
            }
        };

        let lower_name = header.name.to_ascii_lowercase();
        if vue_mode && let Some(dyn_stmt) = extract_vue_dynamic_arg_expr(header.name, &lower_name)?
        {
            accum.out.inner_stmts.push(dyn_stmt);
        }

        let Some(val) = raw_val else {
            continue;
        };
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        classify_directive_attr_value(
            header.name,
            &lower_name,
            trimmed,
            vue_mode,
            is_html_element,
            &mut accum,
        )?;
    }

    accum.out.scope_params.extend(accum.loop_scope_params);
    accum.out.scope_params.extend(accum.slot_scope_params);
    Ok(accum.out)
}
