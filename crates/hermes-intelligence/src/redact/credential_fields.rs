// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Structured credential-field redaction for JSON/repr objects, uppercase
//! environment assignments, password assignments, and lowercase YAML/TOML/INI
//! configuration lines.
//!
//! All scanners run in strict linear time without backtracking or panicking.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

#[path = "credential_keys.rs"]
mod credential_keys;

#[cfg(test)]
pub(super) use credential_keys::is_credential_key;
#[cfg(not(test))]
use credential_keys::is_credential_key;
#[cfg(test)]
use credential_keys::split_key_words;
use credential_keys::{
    is_code_expression, is_dotted_code_ref, is_non_secret_value, is_numeric_literal, is_skip_value,
    is_uppercase_env_key, is_word_byte,
};

const MAX_KEY_BYTES: usize = 128;
const MAX_JSON_ESCAPE_SLASHES: usize = 7;

static ENV_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"KEY|TOKEN|SECRET|PASS|CREDENTIAL|AUTH").expect("valid env cue regex")
});

static PASSWORD_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u)password|passwd|pwd").expect("valid password token regex"));

static CRED_KEY_CUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)key|token|secret|pass|pwd|bearer|credential|pin|jwt|pat")
        .expect("valid credential key cue regex")
});

static QUOTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["']"#).expect("valid quote regex"));

#[inline]
fn has_credential_key_cue(key: &str) -> bool {
    key.len() >= 3 && CRED_KEY_CUE_RE.is_match(key)
}

fn take_while_end(bytes: &[u8], start: usize, pred: fn(&u8) -> bool) -> usize {
    start + bytes[start..].iter().take_while(|&&b| pred(&b)).count()
}

fn is_hspace(b: &u8) -> bool {
    b" \t".contains(b)
}

pub(super) fn write_masked_token(value: &str, out: &mut String) {
    if value.len() < 18 {
        out.push_str("***");
        return;
    }
    if value.is_ascii() {
        out.push_str(&value[..6]);
        out.push_str("...");
        out.push_str(&value[value.len() - 4..]);
        return;
    }
    let count = value.chars().count();
    if count < 18 {
        out.push_str("***");
        return;
    }
    let head_end = value.char_indices().nth(6).map_or(value.len(), |(i, _)| i);
    let tail_start = value
        .char_indices()
        .nth(count - 4)
        .map_or(value.len(), |(i, _)| i);
    out.push_str(&value[..head_end]);
    out.push_str("...");
    out.push_str(&value[tail_start..]);
}

#[cfg(test)]
pub(super) fn mask_token(value: &str) -> String {
    let mut out = String::new();
    write_masked_token(value, &mut out);
    out
}

fn write_masked_scalar(value: &str, out: &mut String) {
    // Retaining only part of an escape or doubled quote can invalidate an enclosing scalar.
    if value.contains('\\')
        || value.contains("''")
        || is_numeric_literal(value)
        || value.as_bytes().iter().any(u8::is_ascii_whitespace)
    {
        out.push_str("***");
    } else {
        write_masked_token(value, out);
    }
}

/// Cheap ASCII keyword gate for uppercase `KEY=value` environment assignments.
#[cfg(test)]
pub(super) fn may_have_assignment_key(text: &str) -> bool {
    text.contains('=') && (!text.is_ascii() || ENV_CUE_RE.is_match(text))
}

#[cfg(test)]
fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Cheap ASCII keyword gate for `password`/`passwd`/`pwd` assignments.
#[cfg(test)]
pub(super) fn may_have_password_key(text: &str) -> bool {
    text.contains(['=', ':'])
        && (!text.is_ascii()
            || contains_ascii_ci(text.as_bytes(), b"pass")
            || contains_ascii_ci(text.as_bytes(), b"pwd"))
}

fn scan_key_end(bytes: &[u8], start: usize) -> usize {
    let end = bytes.len().min(start + MAX_KEY_BYTES);
    take_while_end(&bytes[..end], start, |b| {
        b.is_ascii_alphanumeric() || b"_.-".contains(b)
    })
}

/// Finds the byte offset immediately after the matching closing quote at escape
/// depth `esc_len`, optionally stopping at newlines.
fn find_closing_quote(
    bytes: &[u8],
    body_start: usize,
    delim: u8,
    esc_len: usize,
    allow_newline: bool,
) -> Option<usize> {
    let (period, mut slashes) = (2 * (esc_len + 1), 0usize);
    for (offset, &b) in bytes[body_start..].iter().enumerate() {
        if !allow_newline && b == b'\n' {
            return None;
        }
        if b == b'\\' {
            slashes += 1;
            continue;
        }
        if b == delim && slashes >= esc_len && (slashes - esc_len).is_multiple_of(period) {
            return Some(body_start + offset + 1);
        }
        slashes = 0;
    }
    None
}

fn skip_unicode_hspace(text: &str, start: usize) -> usize {
    let rest = &text[start..];
    let offset = rest
        .char_indices()
        .find(|&(_, ch)| !ch.is_whitespace() || matches!(ch, '\n' | '\r'))
        .map_or(rest.len(), |(idx, _)| idx);
    start + offset
}

fn parse_assign_sep(text: &str, pos: usize) -> Option<(u8, usize)> {
    let bytes = text.as_bytes();
    let sep_pos = skip_unicode_hspace(text, pos);
    let (&sep, next) = (bytes.get(sep_pos)?, bytes.get(sep_pos + 1));
    let bad_colon = sep == b':'
        && (next.is_some_and(|b| b":=".contains(b)) || text[sep_pos..].starts_with("://"));
    let bad_eq = sep == b'=' && next.is_some_and(|b| b"=>".contains(b));
    (b":=".contains(&sep) && !bad_colon && !bad_eq)
        .then(|| (sep, skip_unicode_hspace(text, sep_pos + 1)))
}

struct JsonKeyHeader {
    key_quote: u8,
    close_slashes: usize,
    val_start: usize,
}

fn parse_json_key_header(
    text: &str,
    quote_pos: usize,
    open_slashes: usize,
) -> Option<JsonKeyHeader> {
    let bytes = text.as_bytes();
    let (key_quote, key_start) = (bytes[quote_pos], quote_pos + 1);
    let key_end = scan_key_end(bytes, key_start);
    let close_q = take_while_end(bytes, key_end, |b| *b == b'\\');
    let close_slashes = close_q - key_end;
    if key_end - key_start < 3
        || close_slashes > open_slashes
        || close_slashes > MAX_JSON_ESCAPE_SLASHES
        || bytes.get(close_q) != Some(&key_quote)
    {
        return None;
    }
    let sep_pos = take_while_end(bytes, close_q + 1, u8::is_ascii_whitespace);
    if bytes.get(sep_pos) != Some(&b':') {
        return None;
    }
    let key = &text[key_start..key_end];
    if !has_credential_key_cue(key) || !is_credential_key(key) {
        return None;
    }
    Some(JsonKeyHeader {
        key_quote,
        close_slashes,
        val_start: take_while_end(bytes, sep_pos + 1, u8::is_ascii_whitespace),
    })
}

enum JsonValueEdit {
    Quoted {
        val_start: usize,
        esc_len: usize,
        quote: u8,
        inner_start: usize,
        inner_end: usize,
        close_end: usize,
    },
    Bare {
        val_start: usize,
        end: usize,
        esc_len: usize,
        quote: u8,
    },
}

fn try_redact_json_quoted(text: &str, hdr: &JsonKeyHeader) -> Option<JsonValueEdit> {
    let (bytes, quote_pos) = (text.as_bytes(), hdr.val_start + hdr.close_slashes);
    let &val_quote = bytes.get(quote_pos)?;
    if !b"\"'".contains(&val_quote) || !bytes[hdr.val_start..quote_pos].iter().all(|&b| b == b'\\')
    {
        return None;
    }
    let close_end = find_closing_quote(bytes, quote_pos + 1, val_quote, hdr.close_slashes, false)?;
    let inner_start = quote_pos + 1;
    let inner_end = close_end - 1 - hdr.close_slashes;
    let inner = &text[inner_start..inner_end];
    if is_skip_value(inner, hdr.key_quote == b'"' && val_quote == b'"') {
        return None;
    }
    Some(JsonValueEdit::Quoted {
        val_start: hdr.val_start,
        esc_len: hdr.close_slashes,
        quote: val_quote,
        inner_start,
        inner_end,
        close_end,
    })
}

fn try_redact_json_bare(text: &str, hdr: &JsonKeyHeader) -> Option<JsonValueEdit> {
    let bytes = text.as_bytes();
    let end = take_while_end(bytes, hdr.val_start, |b| {
        b.is_ascii_alphanumeric() || b"_.+-/=".contains(b)
    });
    let raw = &text[hdr.val_start..end];
    let skip = raw.is_empty() || bytes.get(end) == Some(&b'(') || is_non_secret_value(raw);
    if skip || is_dotted_code_ref(raw) {
        return None;
    }
    Some(JsonValueEdit::Bare {
        val_start: hdr.val_start,
        end,
        esc_len: hdr.close_slashes,
        quote: hdr.key_quote,
    })
}

fn match_json_field(text: &str, pos: usize, open_slashes: usize) -> Option<JsonValueEdit> {
    let hdr = parse_json_key_header(text, pos, open_slashes)?;
    try_redact_json_quoted(text, &hdr).or_else(|| try_redact_json_bare(text, &hdr))
}

fn apply_json_edit(text: &str, copied: usize, edit: JsonValueEdit, out: &mut String) -> usize {
    match edit {
        JsonValueEdit::Quoted {
            val_start,
            esc_len,
            quote,
            inner_start,
            inner_end,
            close_end,
        } => {
            out.push_str(&text[copied..val_start]);
            let esc = &text[val_start..val_start + esc_len];
            out.push_str(esc);
            out.push(quote as char);
            write_masked_scalar(&text[inner_start..inner_end], out);
            out.push_str(esc);
            out.push(quote as char);
            close_end
        }
        JsonValueEdit::Bare {
            val_start,
            end,
            esc_len,
            quote,
        } => {
            out.push_str(&text[copied..val_start]);
            for _ in 0..esc_len {
                out.push('\\');
            }
            out.push(quote as char);
            out.push_str("***");
            for _ in 0..esc_len {
                out.push('\\');
            }
            out.push(quote as char);
            end
        }
    }
}

fn may_have_json_field(text: &str) -> bool {
    text.contains(':') && text.contains(['"', '\''])
}

fn scan_json_fields(text: &str, stop_on_first: bool) -> (Option<String>, bool) {
    if !may_have_json_field(text) {
        return (None, false);
    }
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(m) = QUOTE_RE.find_at(text, pos) else {
            break;
        };
        let i = m.start();
        let max_back = (i - copied).min(MAX_JSON_ESCAPE_SLASHES);
        let mut open = 0usize;
        while open < max_back && bytes[i - 1 - open] == b'\\' {
            open += 1;
        }
        if let Some(edit) = match_json_field(text, i, open) {
            if stop_on_first {
                return (None, true);
            }
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            copied = apply_json_edit(text, copied, edit, buf);
            pos = copied;
        } else {
            pos = i + 1;
        }
    }
    if let Some(ref mut buf) = out {
        buf.push_str(&text[copied..]);
    }
    let changed = out.is_some();
    (out, changed)
}

/// Masks quoted and bare numeric/scalar credential fields in JSON, escaped
/// JSON, and single-quoted object representations.
pub(super) fn redact_json_fields(text: &str) -> Cow<'_, str> {
    match scan_json_fields(text, false).0 {
        None => Cow::Borrowed(text),
        Some(updated) => Cow::Owned(updated),
    }
}

/// Whether `text` contains at least one credential JSON field that would be masked.
pub(super) fn has_json_field_match(text: &str) -> bool {
    scan_json_fields(text, true).1
}

fn scan_env_value(bytes: &[u8], val_start: usize) -> Option<(usize, usize, usize)> {
    let &first = bytes.get(val_start)?;
    let start = if b"\"'".contains(&first) {
        if let Some(close_end) = find_closing_quote(bytes, val_start + 1, first, 0, false) {
            return Some((val_start + 1, close_end - 1, close_end));
        }
        val_start + 1
    } else {
        val_start
    };
    let mut escaped = false;
    let end = bytes[start..]
        .iter()
        .position(|&b| {
            let delimiter = b.is_ascii_whitespace() || (!escaped && b"\"'".contains(&b));
            escaped = !escaped && b == b'\\';
            delimiter
        })
        .map_or(bytes.len(), |offset| start + offset);
    (end > start).then_some((start, end, end))
}

#[derive(Debug, PartialEq, Eq)]
enum WordMatch {
    MaskScalar {
        start: usize,
        inner_end: usize,
        total_end: usize,
    },
    ReplaceLiteral {
        start: usize,
        end: usize,
        literal: &'static str,
    },
    Skip(usize),
}

#[inline]
fn is_env_key_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

fn match_env_assign(text: &str, start: usize) -> Option<WordMatch> {
    let bytes = text.as_bytes();
    let key_end = take_while_end(bytes, start, |b| is_env_key_byte(*b));
    if bytes.get(key_end).is_some_and(is_word_byte) || !is_uppercase_env_key(&text[start..key_end])
    {
        return None;
    }
    let (b'=', val_start) = parse_assign_sep(text, key_end)? else {
        return None;
    };
    let (inner_s, inner_e, total_e) = scan_env_value(bytes, val_start)?;
    let inner = &text[inner_s..inner_e];
    let quoted = b"\"'".contains(&bytes[inner_s - 1]);
    if is_skip_value(inner, quoted) {
        return Some(WordMatch::Skip(total_e));
    }
    Some(WordMatch::MaskScalar {
        start: inner_s,
        inner_end: inner_e,
        total_end: total_e,
    })
}

fn scan_env_assignments(text: &str, stop_on_first: bool) -> (Option<String>, bool) {
    if !text.contains('=') {
        return (None, false);
    }
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut cursor = 0usize;
    let mut search_pos = 0usize;
    while search_pos < bytes.len() {
        let Some(m) = ENV_CUE_RE.find_at(text, search_pos) else {
            break;
        };
        let mut word_start = m.start();
        while word_start > cursor && is_env_key_byte(bytes[word_start - 1]) {
            word_start -= 1;
        }
        let word_end = take_while_end(bytes, m.end(), |b| is_env_key_byte(*b));
        if word_start == 0 || !is_word_byte(&bytes[word_start - 1]) {
            match match_env_assign(text, word_start) {
                Some(WordMatch::MaskScalar {
                    start,
                    inner_end,
                    total_end,
                }) => {
                    if stop_on_first {
                        return (None, true);
                    }
                    let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                    buf.push_str(&text[copied..start]);
                    write_masked_scalar(&text[start..inner_end], buf);
                    buf.push_str(&text[inner_end..total_end]);
                    copied = total_end;
                    cursor = total_end;
                    search_pos = total_end;
                    continue;
                }
                Some(WordMatch::Skip(end)) => {
                    cursor = end;
                    search_pos = end;
                    continue;
                }
                _ => {}
            }
        }
        search_pos = word_end;
    }
    if let Some(ref mut buf) = out {
        buf.push_str(&text[copied..]);
    }
    let changed = out.is_some();
    (out, changed)
}

/// Masks uppercase `ENV_VAR=value` credential assignments.
pub(super) fn redact_env_assignments(text: &str) -> Cow<'_, str> {
    match scan_env_assignments(text, false).0 {
        None => Cow::Borrowed(text),
        Some(updated) => Cow::Owned(updated),
    }
}

/// Whether `text` contains at least one uppercase `ENV_VAR=value` assignment that would be masked.
pub(super) fn has_env_assignment_match(text: &str) -> bool {
    scan_env_assignments(text, true).1
}

fn scan_password_quoted(bytes: &[u8], val_start: usize) -> Option<(usize, usize, usize)> {
    let close_end = match *bytes.get(val_start)? {
        b'"' => find_closing_quote(bytes, val_start + 1, b'"', 0, true)?,
        b'\'' => find_closing_single_quote(bytes, val_start + 1, true)?,
        _ => return None,
    };
    Some((val_start + 1, close_end - 1, close_end))
}

fn match_password_assign(text: &str, start: usize) -> Option<WordMatch> {
    let bytes = text.as_bytes();
    let key_end = take_while_end(bytes, start, u8::is_ascii_alphabetic);
    let key = &text[start..key_end];
    let is_password_key = key.eq_ignore_ascii_case("password")
        || key.eq_ignore_ascii_case("passwd")
        || key.eq_ignore_ascii_case("pwd");
    if !is_password_key || bytes.get(key_end).is_some_and(is_word_byte) {
        return None;
    }
    let (sep, val_start) = parse_assign_sep(text, key_end)?;
    let prefix = text[..start].trim_end_matches([' ', '\t']);
    let prefix = prefix
        .strip_suffix('-')
        .unwrap_or(prefix)
        .trim_end_matches([' ', '\t']);
    let (inner_s, inner_e, total_e) = if let Some(span) = scan_password_quoted(bytes, val_start) {
        span
    } else if !b"\"'#".contains(bytes.get(val_start)?)
        && (prefix.is_empty() || prefix.ends_with(['\n', '\r']))
    {
        let line = text[val_start..].split(['\n', '\r']).next()?;
        let end = val_start + plain_scalar(line).len();
        (val_start, end, end)
    } else {
        scan_env_value(bytes, val_start)?
    };
    let inner = &text[inner_s..inner_e];
    if (sep == b'=' && inner_s == val_start && inner.contains('&')) || inner.chars().count() < 4 {
        return None;
    }
    if is_non_secret_value(inner) {
        return Some(WordMatch::Skip(total_e));
    }
    Some(WordMatch::ReplaceLiteral {
        start,
        end: total_e,
        literal: "[REDACTED_PASSWORD]",
    })
}

fn scan_password_assignments(text: &str, stop_on_first: bool) -> (Option<String>, bool) {
    if !text.contains(['=', ':']) {
        return (None, false);
    }
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut search_pos = 0usize;
    while search_pos < bytes.len() {
        let Some(m) = PASSWORD_TOKEN_RE.find_at(text, search_pos) else {
            break;
        };
        let start = m.start();
        if start == 0 || !is_word_byte(&bytes[start - 1]) {
            match match_password_assign(text, start) {
                Some(WordMatch::ReplaceLiteral {
                    start,
                    end,
                    literal,
                }) => {
                    if stop_on_first {
                        return (None, true);
                    }
                    let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                    buf.push_str(&text[copied..start]);
                    buf.push_str(literal);
                    copied = end;
                    search_pos = end;
                    continue;
                }
                Some(WordMatch::Skip(end)) => {
                    search_pos = end;
                    continue;
                }
                _ => {}
            }
        }
        search_pos = m.end();
    }
    if let Some(ref mut buf) = out {
        buf.push_str(&text[copied..]);
    }
    let changed = out.is_some();
    (out, changed)
}

/// Masks `password`/`passwd`/`pwd` assignments with `[REDACTED_PASSWORD]`.
pub(super) fn redact_password_assignments(text: &str) -> Cow<'_, str> {
    match scan_password_assignments(text, false).0 {
        None => Cow::Borrowed(text),
        Some(updated) => Cow::Owned(updated),
    }
}

/// Whether `text` contains at least one password assignment that would be masked.
pub(super) fn has_password_assignment_match(text: &str) -> bool {
    scan_password_assignments(text, true).1
}

fn strip_config_prefix(body: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let pos = take_while_end(bytes, 0, is_hspace);
    let rest = &body[pos..];
    if rest.is_empty() || rest.starts_with('#') || rest.starts_with("//") {
        return None;
    }
    let after = ["- ", "-\t", "export ", "export\t"]
        .iter()
        .find_map(|p| rest.starts_with(p).then_some(pos + p.len()));
    let next = after.map_or(pos, |idx| take_while_end(bytes, idx, is_hspace));
    (next < bytes.len()).then_some(next)
}

fn parse_config_key(body: &str, start: usize) -> Option<(&str, usize, bool)> {
    let bytes = body.as_bytes();
    if b"\"'".contains(&bytes[start]) {
        let close = find_closing_quote(bytes, start + 1, bytes[start], 0, false)?;
        return Some((&body[start + 1..close - 1], close, true));
    }
    (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_').then(|| {
        let end = scan_key_end(bytes, start);
        (&body[start..end], end, false)
    })
}

fn parse_config_assign(body: &str) -> Option<(u8, usize)> {
    let (key, after_key, quoted) = parse_config_key(body, strip_config_prefix(body)?)?;
    if !has_credential_key_cue(key) {
        return None;
    }
    let (sep, val_start) = parse_assign_sep(body, after_key)?;
    let block = body[val_start..].starts_with(['|', '>']);
    let skip = (quoted && sep != b'=' && !block) || (sep == b'=' && is_uppercase_env_key(key));
    (!skip && is_credential_key(key)).then_some((sep, val_start))
}

fn find_closing_single_quote(
    bytes: &[u8],
    body_start: usize,
    allow_newline: bool,
) -> Option<usize> {
    let mut iter = bytes.iter().enumerate().skip(body_start);
    while let Some((idx, &byte)) = iter.next() {
        match byte {
            b'\n' if !allow_newline => return None,
            b'\'' if bytes.get(idx + 1) == Some(&b'\'') => {
                let _ = iter.next();
            }
            b'\'' => return Some(idx + 1),
            _ => {}
        }
    }
    None
}

fn config_quoted_span(body: &str, val_start: usize, quote: u8) -> Option<(usize, usize)> {
    let close = if quote == b'\'' {
        find_closing_single_quote(body.as_bytes(), val_start + 1, false)?
    } else {
        find_closing_quote(body.as_bytes(), val_start + 1, quote, 0, false)?
    };
    let tail = body[close..].trim_start_matches([' ', '\t']);
    let ok = tail.is_empty() || tail.as_bytes().first().is_some_and(|b| b"#,;".contains(b));
    ok.then_some((val_start + 1, close - 1))
}

fn plain_scalar(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    let cut = bytes
        .windows(2)
        .position(|w| is_hspace(&w[0]) && w[1] == b'#');
    rest[..cut.unwrap_or(rest.len())].trim_end_matches([' ', '\t'])
}

fn config_unquoted_span(body: &str, val_start: usize, sep: u8) -> Option<(usize, usize)> {
    let val = plain_scalar(&body[val_start..]);
    let ok =
        !val.is_empty() && (sep == b'=' || !val.as_bytes().iter().any(u8::is_ascii_whitespace));
    (ok && !is_code_expression(val, sep)).then_some((val_start, val_start + val.len()))
}

enum ConfigLineEdit {
    BlockLine { depth: usize, body_len: usize },
    Scalar { start: usize, end: usize },
}

fn match_config_line(line: &str, block: &mut Option<usize>) -> Option<ConfigLineEdit> {
    let body = line.trim_end_matches(['\r', '\n']);
    if let Some(indent) = *block {
        let content = body.trim_start_matches([' ', '\t']);
        if content.is_empty() {
            return None;
        }
        let depth = body.len() - content.len();
        if depth > indent {
            return (content != "***").then_some(ConfigLineEdit::BlockLine {
                depth,
                body_len: body.len(),
            });
        }
        *block = None;
    }
    let (sep, val_start) = parse_config_assign(body)?;
    let &first = body.as_bytes().get(val_start)?;
    if sep == b':' && matches!(first, b'|' | b'>') {
        *block = strip_config_prefix(body);
        return None;
    }
    let (start, end) = if b"#{[|>".contains(&first) {
        return None;
    } else if b"\"'".contains(&first) {
        config_quoted_span(body, val_start, first)?
    } else {
        config_unquoted_span(body, val_start, sep)?
    };
    if is_non_secret_value(&body[start..end]) {
        return None;
    }
    Some(ConfigLineEdit::Scalar { start, end })
}

fn scan_config_assignments(text: &str, stop_on_first: bool) -> (Option<String>, bool) {
    if !text.contains([':', '=']) {
        return (None, false);
    }
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut offset = 0usize;
    let mut block = None;
    for line in text.split_inclusive('\n') {
        if let Some(edit) = match_config_line(line, &mut block) {
            if stop_on_first {
                return (None, true);
            }
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[copied..offset]);
            match edit {
                ConfigLineEdit::BlockLine { depth, body_len } => {
                    buf.push_str(&line[..depth]);
                    buf.push_str("***");
                    buf.push_str(&line[body_len..]);
                }
                ConfigLineEdit::Scalar { start, end } => {
                    buf.push_str(&line[..start]);
                    write_masked_scalar(&line[start..end], buf);
                    buf.push_str(&line[end..]);
                }
            }
            copied = offset + line.len();
        }
        offset += line.len();
    }
    if let Some(ref mut buf) = out {
        buf.push_str(&text[copied..]);
    }
    let changed = out.is_some();
    (out, changed)
}

/// Masks lowercase and mixed-case YAML, TOML, and INI credential assignments
/// (`api_key: ...`, `client_secret: ...`, `private_key: ...`, etc.).
pub(super) fn redact_config_assignments(text: &str) -> Cow<'_, str> {
    match scan_config_assignments(text, false).0 {
        None => Cow::Borrowed(text),
        Some(updated) => Cow::Owned(updated),
    }
}

/// Whether `text` contains at least one config assignment that would be masked.
pub(super) fn has_config_assignment_match(text: &str) -> bool {
    scan_config_assignments(text, true).1
}

#[cfg(test)]
#[path = "credential_field_boundaries.rs"]
mod boundaries;
