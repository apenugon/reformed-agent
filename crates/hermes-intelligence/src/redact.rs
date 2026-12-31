// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Sensitive data redaction — removes API keys, passwords, emails, phones,
//! credit card numbers, and IP addresses from text and messages.
//!
//! Requirement 16.8

use std::borrow::Cow;
use std::sync::{Arc, LazyLock};

use hermes_core::Message;
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};

mod au_tfn;
mod credential_fields;
#[cfg(test)]
mod credential_fields_tests;
#[cfg(test)]
mod parity_tests;
#[cfg(test)]
mod slack_tests;

use credential_fields::{
    has_config_assignment_match, has_env_assignment_match, has_json_field_match,
    has_password_assignment_match, redact_config_assignments, redact_env_assignments,
    redact_json_fields, redact_password_assignments, write_masked_token,
};

// ---------------------------------------------------------------------------
// RedactionPattern
// ---------------------------------------------------------------------------

/// A named pattern for redacting sensitive data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionPattern {
    pub name: String,
    #[serde(
        serialize_with = "serialize_regex",
        deserialize_with = "deserialize_regex"
    )]
    pub regex: Regex,
    pub replacement: String,
}

fn serialize_regex<S: serde::Serializer>(regex: &Regex, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(regex.as_str())
}

fn deserialize_regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Regex, D::Error> {
    let s = String::deserialize(d)?;
    Regex::new(&s).map_err(serde::de::Error::custom)
}

// ---------------------------------------------------------------------------
// Built-in patterns
// ---------------------------------------------------------------------------

/// Built-in redaction patterns for common sensitive data.
static BUILTIN_PATTERNS: LazyLock<Arc<[RedactionPattern]>> = LazyLock::new(|| {
    Arc::from([
        // API keys: sk-..., pk-..., key-..., etc.
        RedactionPattern {
            name: "api_key".into(),
            regex: Regex::new(r#"(?i)(sk-|pk-|key-|api[_-]?key[_\s]*[:=]\s*)[a-zA-Z0-9\-_]{20,}"#)
                .unwrap(),
            replacement: "[REDACTED_API_KEY]".into(),
        },
        // Generic secret tokens (Bearer, token, etc.)
        RedactionPattern {
            name: "auth_token".into(),
            regex: Regex::new(r#"(?i)(bearer\s+|token[_\s]*[:=]\s*)[a-zA-Z0-9\-_.]{20,}"#).unwrap(),
            replacement: "[REDACTED_TOKEN]".into(),
        },
        // Telegram bot tokens: "<digits>:<base64-ish token>"
        RedactionPattern {
            name: "telegram_bot_token".into(),
            regex: Regex::new(r#"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"#).unwrap(),
            replacement: "[REDACTED_TELEGRAM_TOKEN]".into(),
        },
        // Passwords in URLs or assignments
        RedactionPattern {
            name: "password".into(),
            regex: Regex::new(r#"(?i)(password|passwd|pwd)[_\s]*[:=]\s*["']?[^\s"']{4,}"#).unwrap(),
            replacement: "[REDACTED_PASSWORD]".into(),
        },
        // Passwords in URLs: ://user:pass@host
        RedactionPattern {
            name: "url_password".into(),
            regex: Regex::new(r#"://[^:]+:([^@]+)@"#).unwrap(),
            replacement: "://[REDACTED_USER]:[REDACTED]@".into(),
        },
        // Email addresses
        RedactionPattern {
            name: "email".into(),
            regex: Regex::new(r#"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"#).unwrap(),
            replacement: "[REDACTED_EMAIL]".into(),
        },
        // Phone numbers (US-style and international)
        RedactionPattern {
            name: "phone".into(),
            regex: Regex::new(r#"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}"#)
                .unwrap(),
            replacement: "[REDACTED_PHONE]".into(),
        },
        // Credit card numbers (basic pattern for 13-19 digit numbers)
        RedactionPattern {
            name: "credit_card".into(),
            regex: Regex::new(r#"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{1,4}\b"#).unwrap(),
            replacement: "[REDACTED_CC]".into(),
        },
        // IP addresses (IPv4)
        RedactionPattern {
            name: "ipv4".into(),
            regex: Regex::new(r#"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"#).unwrap(),
            replacement: "[REDACTED_IP]".into(),
        },
    ])
});

static EMPTY_PATTERNS: LazyLock<Arc<[RedactionPattern]>> = LazyLock::new(|| Arc::from([]));

static SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "api_key",
    "apikey",
    "client_secret",
    "password",
    "auth",
    "jwt",
    "session",
    "secret",
    "key",
    "code",
    "signature",
    "x-amz-signature",
];

static SENSITIVE_BODY_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "api_key",
    "apikey",
    "client_secret",
    "password",
    "auth",
    "jwt",
    "secret",
    "private_key",
    "authorization",
    "key",
];

static PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(^|[^A-Za-z0-9_-])(",
        r"sk-[A-Za-z0-9_-]{10,}",
        r"|ghp_[A-Za-z0-9]{10,}",
        r"|github_pat_[A-Za-z0-9_]{10,}",
        r"|gho_[A-Za-z0-9]{10,}",
        r"|ghu_[A-Za-z0-9]{10,}",
        r"|ghs_[A-Za-z0-9]{10,}",
        r"|ghr_[A-Za-z0-9]{10,}",
        r"|AIza[A-Za-z0-9_-]{30,}",
        r"|pplx-[A-Za-z0-9]{10,}",
        r"|fal_[A-Za-z0-9_-]{10,}",
        r"|fc-[A-Za-z0-9]{10,}",
        r"|bb_live_[A-Za-z0-9_-]{10,}",
        r"|gAAAA[A-Za-z0-9_=-]{20,}",
        r"|AKIA[A-Z0-9]{16}",
        r"|sk_live_[A-Za-z0-9]{10,}",
        r"|sk_test_[A-Za-z0-9]{10,}",
        r"|rk_live_[A-Za-z0-9]{10,}",
        r"|SG\.[A-Za-z0-9_-]{10,}",
        r"|hf_[A-Za-z0-9]{10,}",
        r"|r8_[A-Za-z0-9]{10,}",
        r"|npm_[A-Za-z0-9]{10,}",
        r"|pypi-[A-Za-z0-9_-]{10,}",
        r"|dop_v1_[A-Za-z0-9]{10,}",
        r"|doo_v1_[A-Za-z0-9]{10,}",
        r"|am_[A-Za-z0-9_-]{10,}",
        r"|sk_[A-Za-z0-9_]{10,}",
        r"|tvly-[A-Za-z0-9]{10,}",
        r"|exa_[A-Za-z0-9]{10,}",
        r"|gsk_[A-Za-z0-9]{10,}",
        r"|syt_[A-Za-z0-9]{10,}",
        r"|retaindb_[A-Za-z0-9]{10,}",
        r"|hsk-[A-Za-z0-9]{10,}",
        r"|mem0_[A-Za-z0-9]{10,}",
        r"|brv_[A-Za-z0-9]{10,}",
        r"|xai-[A-Za-z0-9]{30,}",
        r")"
    ))
    .unwrap()
});

/// Like `PREFIX_RE`, but a token may also follow a literal `\n`, `\r` or `\t`,
/// as it does in JSON source. A shorter token after `xoxe.` is matched on its
/// own, so that the marker does not make it long enough to show its ends.
static ESCAPED_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(^|[^A-Za-z0-9_-]|\\[nrt])(",
        r"xoxe\.(?:xox[baprs]|xapp)-[A-Za-z0-9-]{13,}",
        r"|xox[baprsce]-[A-Za-z0-9-]{10,}",
        r"|xoxd-[A-Za-z0-9%+/=_-]{10,}",
        r"|xapp-[0-9]+-[A-Za-z0-9-]{10,}",
        r"|ASIA[A-Z0-9]{16}\b",
        r"|glpat-[A-Za-z0-9_-]{10,}",
        r"|whsec_[A-Za-z0-9+/=]{16,}",
        r")"
    ))
    .unwrap()
});

static AUTH_HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(authorization:\s*bearer\s+)(\S+)"#).unwrap());

static TELEGRAM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(bot)?(\d{8,}):([-A-Za-z0-9_]{30,})"#).unwrap());

static PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)-----BEGIN[A-Z ]*PRIVATE KEY-----.*?-----END[A-Z ]*PRIVATE KEY-----"#)
        .unwrap()
});

static DB_CONNSTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:]+:)([^@]+)(@)"#)
        .unwrap()
});

static JWT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_=-]{4,}){0,2}"#).unwrap());

static DISCORD_MENTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<@!?(\d{17,20})>"#).unwrap());

static SIGNAL_PHONE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\+[1-9]\d{6,14}\b"#).unwrap());

static URL_WITH_QUERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(https?|wss?|ftp)://([^\s/?#]+)([^\s?#]*)\?([^\s#]+)(#\S*)?"#).unwrap()
});

static URL_USERINFO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(https?|wss?|ftp)://([^/\s:@]+):([^/\s@]+)@"#).unwrap());

static HTTP_REQUEST_TARGET_QUERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+[^ \t\r\n"']*?)\?([^ \t\r\n"']+)"#,
    )
    .unwrap()
});

static FORM_BODY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^[A-Za-z_][A-Za-z0-9_.-]*=[^&\s]*(?:&[A-Za-z_][A-Za-z0-9_.-]*=[^&\s]*)+$"#)
        .unwrap()
});

static EMAIL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"#).unwrap());

static PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}"#).unwrap()
});

static PHONE_ASCII_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?-u)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}"#).unwrap()
});

static CREDIT_CARD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{1,4}\b"#).unwrap());

static CREDIT_CARD_ASCII_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?-u)\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{1,4}\b"#).unwrap());

static IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"#).unwrap());

static IPV4_ASCII_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?-u)\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"#).unwrap());

const CUE_ESCAPED_PREFIX: usize = 0;
const CUE_PREFIX: usize = 1;
const CUE_PRIVATE_KEY: usize = 2;
const CUE_JWT: usize = 3;
const CUE_SCHEME: usize = 4;

const ESCAPED_PREFIX_LITERALS: &str = r"xox|xapp-|ASIA|glpat-|whsec_";
const PREFIX_LITERALS: &str = concat!(
    r"sk-|ghp_|github_pat_|gho_|ghu_|ghs_|ghr_|AIza|pplx-|fal_|fc-|",
    r"bb_live_|gAAAA|AKIA|sk_|rk_live_|SG\.|hf_|r8_|npm_|pypi-|",
    r"dop_v1_|doo_v1_|am_|tvly-|exa_|gsk_|syt_|retaindb_|hsk-|",
    r"mem0_|brv_|xai-"
);

static ESCAPED_PREFIX_CUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(ESCAPED_PREFIX_LITERALS).expect("valid escaped prefix cue"));

static PREFIX_CUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PREFIX_LITERALS).expect("valid prefix cue"));

/// Single-pass 3-byte Slim-AVX2 Teddy prefilter (41 exact literals, all >= 3 bytes).
/// Keeping every literal >= 3 bytes prevents 1-byte mask collapse in Teddy.
static EXACT_CRED_ANY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"{ESCAPED_PREFIX_LITERALS}|{PREFIX_LITERALS}|-----BEGIN|eyJ|://"
    ))
    .expect("valid exact credential prefilter")
});

/// Single-pass exact-literal classifier for credential patterns.
static EXACT_CRED_CUES: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        ESCAPED_PREFIX_LITERALS,
        PREFIX_LITERALS,
        r"-----BEGIN",
        r"eyJ",
        r"://",
    ])
    .expect("valid exact credential cue set")
});

const CI_ENV_UPPER: usize = 0;
const CI_PASS_OR_PWD: usize = 1;
const CI_OTHER_CRED_KEY: usize = 2;
const CI_AUTH_HEADER: usize = 3;

/// Slim-AVX2 Teddy prefilters (48 literals each, all >= 3 bytes) guarding `CI_CRED_CUES`.
static CI_CRED_A: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)key|tok|sec|pas|pwd|aut").expect("valid ci credential prefilter A")
});

static CI_CRED_B: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)bea|cred|pin|jwt|pat").expect("valid ci credential prefilter B")
});

/// Case-insensitive keyword classifier for assignment, JSON, config,
/// and authorization-header credential passes (run only after Teddy prefilters hit).
static CI_CRED_CUES: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        r"KEY|TOKEN|SECRET|PASS|CREDENTIAL|AUTH",
        r"(?i-u)pass|pwd",
        r"(?i-u)key|token|secret|bearer|credential|pin|jwt|pat",
        r"(?i-u)authorization:",
    ])
    .expect("valid case-insensitive credential cue set")
});

fn is_sensitive_key(key: &str, set: &[&str]) -> bool {
    set.iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(key))
}

fn query_has_unmasked_secret(query: &str, sensitive_keys: &[&str]) -> bool {
    query.split('&').any(|pair| {
        pair.split_once('=')
            .is_some_and(|(key, value)| value != "***" && is_sensitive_key(key, sensitive_keys))
    })
}

fn write_redacted_query_string(query: &str, sensitive_keys: &[&str], out: &mut String) {
    for (idx, pair) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((key, _)) if is_sensitive_key(key, sensitive_keys) => {
                out.push_str(key);
                out.push_str("=***");
            }
            _ => out.push_str(pair),
        }
    }
}

fn redact_form_body(text: &str) -> Cow<'_, str> {
    if text.is_empty() || text.contains('\n') || !text.contains('&') {
        return Cow::Borrowed(text);
    }
    let trimmed = text.trim();
    if !FORM_BODY_RE.is_match(trimmed) {
        return Cow::Borrowed(text);
    }
    if trimmed.len() == text.len() && !query_has_unmasked_secret(trimmed, SENSITIVE_BODY_KEYS) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(trimmed.len());
    write_redacted_query_string(trimmed, SENSITIVE_BODY_KEYS, &mut out);
    Cow::Owned(out)
}

fn has_form_body_change(text: &str) -> bool {
    if text.is_empty() || text.contains('\n') || !text.contains('&') {
        return false;
    }
    let trimmed = text.trim();
    if !FORM_BODY_RE.is_match(trimmed) {
        return false;
    }
    trimmed.len() != text.len() || query_has_unmasked_secret(trimmed, SENSITIVE_BODY_KEYS)
}

fn same_pattern(left: &RedactionPattern, right: &RedactionPattern) -> bool {
    left.name == right.name
        && left.regex.as_str() == right.regex.as_str()
        && left.replacement == right.replacement
}

fn is_builtin_pattern(pattern: &RedactionPattern) -> bool {
    BUILTIN_PATTERNS
        .iter()
        .any(|builtin| same_pattern(pattern, builtin))
}

fn has_builtin_patterns(patterns: &[RedactionPattern]) -> bool {
    BUILTIN_PATTERNS.iter().all(|builtin| {
        patterns
            .iter()
            .any(|pattern| same_pattern(pattern, builtin))
    })
}

fn apply_cow(
    current: Cow<'_, str>,
    f: impl for<'b> FnOnce(&'b str) -> Cow<'b, str>,
) -> Cow<'_, str> {
    match f(&current) {
        Cow::Borrowed(_) => current,
        Cow::Owned(updated) => Cow::Owned(updated),
    }
}

fn replace_captures_lazy<'a>(
    re: &Regex,
    text: &'a str,
    mut would_change: impl FnMut(&regex::Captures<'_>) -> bool,
    mut write_replacement: impl FnMut(&regex::Captures<'_>, &mut String),
) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut last_end = 0usize;
    for caps in re.captures_iter(text) {
        if !would_change(&caps) {
            continue;
        }
        let whole = caps.get(0).expect("group 0 always matches");
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[last_end..whole.start()]);
        write_replacement(&caps, buf);
        last_end = whole.end();
    }
    match out {
        None => Cow::Borrowed(text),
        Some(mut buf) => {
            buf.push_str(&text[last_end..]);
            Cow::Owned(buf)
        }
    }
}

fn any_capture_matches(
    re: &Regex,
    text: &str,
    mut predicate: impl FnMut(&regex::Captures<'_>) -> bool,
) -> bool {
    re.is_match(text) && re.captures_iter(text).any(|caps| predicate(&caps))
}

fn prev_chars_offset(text: &str, byte_offset: usize, count: usize) -> usize {
    let mut idx = byte_offset;
    for _ in 0..count {
        let Some((prev, _)) = text[..idx].char_indices().next_back() else {
            return 0;
        };
        idx = prev;
    }
    idx
}

fn redact_prefixed_tokens<'a>(
    pattern: &Regex,
    cue: &Regex,
    lookbehind_chars: usize,
    text: &'a str,
) -> Cow<'a, str> {
    let Some(first) = cue.find(text) else {
        return Cow::Borrowed(text);
    };
    let start = prev_chars_offset(text, first.start(), lookbehind_chars);
    let tail = &text[start..];
    let mut out: Option<String> = None;
    let mut last_end = 0usize;
    for caps in pattern.captures_iter(tail) {
        let whole = caps.get(0).expect("group 0 always matches");
        let buf = out.get_or_insert_with(|| {
            let mut s = String::with_capacity(text.len());
            s.push_str(&text[..start]);
            s
        });
        buf.push_str(&tail[last_end..whole.start()]);
        buf.push_str(&caps[1]);
        write_masked_token(&caps[2], buf);
        last_end = whole.end();
    }
    match out {
        None => Cow::Borrowed(text),
        Some(mut buf) => {
            buf.push_str(&tail[last_end..]);
            Cow::Owned(buf)
        }
    }
}

fn has_prefixed_match(pattern: &Regex, cue: &Regex, lookbehind_chars: usize, text: &str) -> bool {
    cue.find(text).is_some_and(|first| {
        let start = prev_chars_offset(text, first.start(), lookbehind_chars);
        pattern.is_match(&text[start..])
    })
}

#[inline]
fn is_digit_or_non_ascii(b: u8) -> bool {
    b.is_ascii_digit() || b >= 0x80
}

#[inline]
fn is_telegram_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

/// Zero-false-negative pre-check for `TELEGRAM_RE` (`(bot)?(\d{8,}):([-A-Za-z0-9_]{30,})`).
fn may_have_telegram_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 39 {
        return false;
    }
    for (colon, _) in text.match_indices(':') {
        if colon < 8 || colon + 30 >= bytes.len() {
            continue;
        }
        if !is_digit_or_non_ascii(bytes[colon - 1])
            || !is_telegram_token_byte(bytes[colon + 1])
            || !is_telegram_token_byte(bytes[colon + 30])
        {
            continue;
        }
        if bytes[colon - 8..colon]
            .iter()
            .all(|&b| is_digit_or_non_ascii(b))
            && bytes[colon + 1..colon + 31]
                .iter()
                .all(|&b| is_telegram_token_byte(b))
        {
            return true;
        }
    }
    false
}

/// Zero-false-negative pre-check for `SIGNAL_PHONE_RE` (`\+[1-9]\d{6,14}\b`).
fn may_have_signal_phone(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 8 {
        return false;
    }
    text.match_indices('+').any(|(idx, _)| {
        idx + 7 < bytes.len() && bytes[idx + 1].is_ascii_digit() && bytes[idx + 1] != b'0'
    })
}

/// Zero-false-negative pre-check for `IPV4_RE` (`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`).
fn may_have_ipv4(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 7 {
        return false;
    }
    if text.is_ascii() {
        for (d1, _) in text.match_indices('.') {
            if d1 == 0 || d1 + 5 >= bytes.len() {
                continue;
            }
            if !bytes[d1 - 1].is_ascii_digit() || !bytes[d1 + 1].is_ascii_digit() {
                continue;
            }
            let d2_end = (d1 + 5).min(bytes.len() - 3);
            let Some(r2) = text[d1 + 2..d2_end].find('.') else {
                continue;
            };
            let d2 = d1 + 2 + r2;
            if !bytes[d2 - 1].is_ascii_digit() || !bytes[d2 + 1].is_ascii_digit() {
                continue;
            }
            let d3_end = (d2 + 5).min(bytes.len() - 1);
            let Some(r3) = text[d2 + 2..d3_end].find('.') else {
                continue;
            };
            let d3 = d2 + 2 + r3;
            if bytes[d3 - 1].is_ascii_digit() && bytes[d3 + 1].is_ascii_digit() {
                return true;
            }
        }
        return false;
    }
    text.match_indices('.').any(|(dot, _)| {
        dot > 0
            && dot + 1 < bytes.len()
            && is_digit_or_non_ascii(bytes[dot - 1])
            && is_digit_or_non_ascii(bytes[dot + 1])
    })
}

#[inline]
fn is_phone_core_byte(b: u8) -> bool {
    b.is_ascii_digit()
        || matches!(
            b,
            b'-' | b'.' | b')' | b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r'
        )
}

/// Stride-8 ASCII pre-check for `CREDIT_CARD_RE` (>= 13 digits) and `PHONE_RE` (>= 10 digits).
///
/// Every ASCII match of either regex contains a contiguous core of at least 10
/// `is_phone_core_byte` bytes with no more than 2 consecutive non-digits, so any
/// stride-8 probe hits a 3-byte window inside that core containing at least one digit.
fn scan_ascii_phone_and_cc(bytes: &[u8]) -> (bool, bool) {
    let len = bytes.len();
    if len < 10 {
        return (false, false);
    }
    let mut may_cc = false;
    let mut may_phone = false;
    let mut k = 0usize;
    let limit = len - 2;
    while k < limit {
        let b0 = bytes[k];
        if is_phone_core_byte(b0) {
            let b1 = bytes[k + 1];
            let b2 = bytes[k + 2];
            if is_phone_core_byte(b1)
                && is_phone_core_byte(b2)
                && (b0.is_ascii_digit() || b1.is_ascii_digit() || b2.is_ascii_digit())
            {
                let mut start = k;
                while start > 0 && is_phone_core_byte(bytes[start - 1]) {
                    start -= 1;
                }
                let mut end = k + 3;
                while end < len && is_phone_core_byte(bytes[end]) {
                    end += 1;
                }
                if end - start >= 10 {
                    let digits = bytes[start..end]
                        .iter()
                        .filter(|b| b.is_ascii_digit())
                        .count();
                    if digits >= 10 {
                        may_phone = true;
                        if digits >= 13 {
                            may_cc = true;
                            break;
                        }
                    }
                }
                k = end + 1;
                continue;
            }
        }
        k += 8;
    }
    (may_cc, may_phone)
}

struct CredentialGates {
    escaped_prefix: bool,
    prefix: bool,
    env_upper: bool,
    json_field: bool,
    auth_header: bool,
    has_colon: bool,
    private_key: bool,
    scheme: bool,
    jwt: bool,
    query: bool,
    has_eq: bool,
    password: bool,
    config: bool,
}

fn compute_credential_gates(text: &str) -> CredentialGates {
    let (escaped_prefix, prefix, private_key, jwt, scheme) =
        if let Some(first_exact) = EXACT_CRED_ANY.find(text) {
            let exact = EXACT_CRED_CUES.matches(&text[first_exact.start()..]);
            (
                exact.matched(CUE_ESCAPED_PREFIX),
                exact.matched(CUE_PREFIX),
                exact.matched(CUE_PRIVATE_KEY),
                exact.matched(CUE_JWT),
                exact.matched(CUE_SCHEME),
            )
        } else {
            (false, false, false, false, false)
        };
    let has_colon = text.contains(':');
    let has_eq = text.contains('=');
    let query = has_eq && text.contains('?');
    let (env_upper, pass_or_pwd, other_key, auth_header) = if has_colon || has_eq {
        let first_ci = match (CI_CRED_A.find(text), CI_CRED_B.find(text)) {
            (Some(a), Some(b)) => Some(a.start().min(b.start())),
            (Some(a), None) => Some(a.start()),
            (None, Some(b)) => Some(b.start()),
            (None, None) => None,
        };
        if let Some(start) = first_ci {
            let ci = CI_CRED_CUES.matches(&text[start..]);
            (
                ci.matched(CI_ENV_UPPER),
                ci.matched(CI_PASS_OR_PWD),
                ci.matched(CI_OTHER_CRED_KEY),
                ci.matched(CI_AUTH_HEADER),
            )
        } else {
            (false, false, false, false)
        }
    } else {
        (false, false, false, false)
    };
    let cred_key = pass_or_pwd || other_key;
    CredentialGates {
        escaped_prefix,
        prefix,
        env_upper: has_eq && env_upper,
        json_field: has_colon && cred_key,
        auth_header: has_colon && auth_header,
        has_colon,
        private_key,
        scheme,
        jwt,
        query,
        has_eq,
        password: (has_colon || has_eq) && pass_or_pwd,
        config: (has_colon || has_eq) && cred_key,
    }
}

fn redact_auth_header(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &AUTH_HEADER_RE,
        text,
        |caps| &caps[2] != "***",
        |caps, out| {
            out.push_str(&caps[1]);
            write_masked_token(&caps[2], out);
        },
    )
}

fn redact_telegram_tokens(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &TELEGRAM_RE,
        text,
        |_| true,
        |caps, out| {
            if let Some(bot) = caps.get(1) {
                out.push_str(bot.as_str());
            }
            out.push_str(&caps[2]);
            out.push_str(":***");
        },
    )
}

fn redact_db_connstr(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &DB_CONNSTR_RE,
        text,
        |caps| &caps[2] != "***",
        |caps, out| {
            out.push_str(&caps[1]);
            out.push_str("***");
            out.push_str(&caps[3]);
        },
    )
}

fn redact_jwts(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &JWT_RE,
        text,
        |_| true,
        |caps, out| write_masked_token(&caps[0], out),
    )
}

fn redact_credential_patterns<'a>(
    mut result: Cow<'a, str>,
    gates: &CredentialGates,
) -> Cow<'a, str> {
    if gates.escaped_prefix {
        result = apply_cow(result, |s| {
            redact_prefixed_tokens(&ESCAPED_PREFIX_RE, &ESCAPED_PREFIX_CUE_RE, 2, s)
        });
    }
    if gates.prefix {
        result = apply_cow(result, |s| {
            redact_prefixed_tokens(&PREFIX_RE, &PREFIX_CUE_RE, 1, s)
        });
    }
    if gates.env_upper {
        result = apply_cow(result, redact_env_assignments);
    }
    if gates.json_field {
        result = apply_cow(result, redact_json_fields);
    }
    if gates.auth_header {
        result = apply_cow(result, redact_auth_header);
    }
    if gates.has_colon && may_have_telegram_token(&result) {
        result = apply_cow(result, redact_telegram_tokens);
    }
    if gates.private_key {
        result = apply_cow(result, |s| {
            PRIVATE_KEY_RE.replace_all(s, "[REDACTED PRIVATE KEY]")
        });
    }
    if gates.scheme && result.contains('@') {
        result = apply_cow(result, redact_db_connstr);
    }
    if gates.jwt {
        result = apply_cow(result, redact_jwts);
    }
    result
}

fn redact_url_query(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &URL_WITH_QUERY_RE,
        text,
        |caps| query_has_unmasked_secret(&caps[4], SENSITIVE_QUERY_PARAMS),
        |caps, out| {
            out.push_str(&caps[1]);
            out.push_str("://");
            out.push_str(&caps[2]);
            out.push_str(&caps[3]);
            out.push('?');
            write_redacted_query_string(&caps[4], SENSITIVE_QUERY_PARAMS, out);
            if let Some(fragment) = caps.get(5) {
                out.push_str(fragment.as_str());
            }
        },
    )
}

fn redact_url_userinfo(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &URL_USERINFO_RE,
        text,
        |caps| &caps[3] != "***",
        |caps, out| {
            out.push_str(&caps[1]);
            out.push_str("://");
            out.push_str(&caps[2]);
            out.push_str(":***@");
        },
    )
}

fn redact_http_target_query(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &HTTP_REQUEST_TARGET_QUERY_RE,
        text,
        |caps| query_has_unmasked_secret(&caps[2], SENSITIVE_QUERY_PARAMS),
        |caps, out| {
            out.push_str(&caps[1]);
            out.push('?');
            write_redacted_query_string(&caps[2], SENSITIVE_QUERY_PARAMS, out);
        },
    )
}

fn redact_url_and_config_patterns<'a>(
    mut result: Cow<'a, str>,
    gates: &CredentialGates,
) -> Cow<'a, str> {
    if gates.scheme && gates.query && gates.has_eq {
        result = apply_cow(result, redact_url_query);
    }
    if gates.scheme && result.contains('@') {
        result = apply_cow(result, redact_url_userinfo);
    }
    if gates.query && gates.has_eq {
        result = apply_cow(result, redact_http_target_query);
    }
    result = apply_cow(result, redact_form_body);
    if gates.password {
        result = apply_cow(result, redact_password_assignments);
    }
    if gates.config {
        result = apply_cow(result, redact_config_assignments);
    }
    result
}

fn write_masked_signal_phone(phone: &str, out: &mut String) {
    if phone.is_ascii() {
        let keep = if phone.len() <= 8 { 2 } else { 4 };
        out.push_str(&phone[..keep]);
        out.push_str("****");
        out.push_str(&phone[phone.len() - keep..]);
        return;
    }
    // `\d` matches any Unicode digit, so count characters, not bytes.
    let count = phone.chars().count();
    let keep = if count <= 8 { 2 } else { 4 };
    let head_end = phone
        .char_indices()
        .nth(keep)
        .map_or(phone.len(), |(i, _)| i);
    let tail_start = phone
        .char_indices()
        .nth(count - keep)
        .map_or(phone.len(), |(i, _)| i);
    out.push_str(&phone[..head_end]);
    out.push_str("****");
    out.push_str(&phone[tail_start..]);
}

fn redact_discord_mentions(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &DISCORD_MENTION_RE,
        text,
        |_| true,
        |caps, out| {
            if caps[0].contains('!') {
                out.push_str("<@!***>");
            } else {
                out.push_str("<@***>");
            }
        },
    )
}

fn redact_signal_phones(text: &str) -> Cow<'_, str> {
    replace_captures_lazy(
        &SIGNAL_PHONE_RE,
        text,
        |_| true,
        |caps, out| write_masked_signal_phone(&caps[0], out),
    )
}

fn redact_pii_patterns(mut result: Cow<'_, str>) -> Cow<'_, str> {
    let ascii = result.is_ascii();
    let has_at = result.contains('@');
    let has_plus = result.contains('+');
    let has_tfn = au_tfn::AU_TFN_CUE_RE.is_match(&result);
    let (may_cc, may_phone) = if ascii {
        scan_ascii_phone_and_cc(result.as_bytes())
    } else {
        (true, true)
    };
    let may_ipv4 = may_have_ipv4(&result);

    if has_at && result.contains("<@") {
        result = apply_cow(result, redact_discord_mentions);
    }
    if has_plus && may_have_signal_phone(&result) {
        result = apply_cow(result, redact_signal_phones);
    }
    if may_cc {
        let re = if ascii {
            &*CREDIT_CARD_ASCII_RE
        } else {
            &*CREDIT_CARD_RE
        };
        result = apply_cow(result, |s| re.replace_all(s, "[REDACTED_CC]"));
    }
    if has_at {
        result = apply_cow(result, |s| EMAIL_RE.replace_all(s, "[REDACTED_EMAIL]"));
    }
    if has_tfn {
        result = apply_cow(result, au_tfn::redact_au_tfns);
    }
    if may_phone {
        let re = if ascii { &*PHONE_ASCII_RE } else { &*PHONE_RE };
        result = apply_cow(result, |s| re.replace_all(s, "[REDACTED_PHONE]"));
    }
    if may_ipv4 {
        let re = if ascii { &*IPV4_ASCII_RE } else { &*IPV4_RE };
        result = apply_cow(result, |s| re.replace_all(s, "[REDACTED_IP]"));
    }
    result
}

fn redact_credentials_cow(text: &str) -> Cow<'_, str> {
    let masked = hermes_core::secret_values::mask(text);
    let gates = compute_credential_gates(&masked);
    let result = redact_credential_patterns(masked, &gates);
    redact_url_and_config_patterns(result, &gates)
}

fn redact_builtin_cow(text: &str) -> Cow<'_, str> {
    if text.is_empty() {
        return Cow::Borrowed(text);
    }
    redact_pii_patterns(redact_credentials_cow(text))
}

#[cfg(test)]
fn redact_builtin_text(text: &str) -> String {
    redact_builtin_cow(text).into_owned()
}

fn has_direct_credential_match(text: &str, gates: &CredentialGates) -> bool {
    (gates.escaped_prefix
        && has_prefixed_match(&ESCAPED_PREFIX_RE, &ESCAPED_PREFIX_CUE_RE, 2, text))
        || (gates.prefix && has_prefixed_match(&PREFIX_RE, &PREFIX_CUE_RE, 1, text))
        || (gates.env_upper && has_env_assignment_match(text))
        || (gates.json_field && has_json_field_match(text))
        || (gates.auth_header && any_capture_matches(&AUTH_HEADER_RE, text, |c| &c[2] != "***"))
        || (gates.has_colon && may_have_telegram_token(text) && TELEGRAM_RE.is_match(text))
        || (gates.private_key && PRIVATE_KEY_RE.is_match(text))
        || (gates.jwt && JWT_RE.is_match(text))
}

fn has_url_or_field_credential_match(text: &str, gates: &CredentialGates) -> bool {
    let has_at_with_scheme = gates.scheme && text.contains('@');
    (has_at_with_scheme && any_capture_matches(&DB_CONNSTR_RE, text, |c| &c[2] != "***"))
        || (has_at_with_scheme && any_capture_matches(&URL_USERINFO_RE, text, |c| &c[3] != "***"))
        || (gates.scheme
            && gates.query
            && gates.has_eq
            && any_capture_matches(&URL_WITH_QUERY_RE, text, |c| {
                query_has_unmasked_secret(&c[4], SENSITIVE_QUERY_PARAMS)
            }))
        || (gates.query
            && gates.has_eq
            && any_capture_matches(&HTTP_REQUEST_TARGET_QUERY_RE, text, |c| {
                query_has_unmasked_secret(&c[2], SENSITIVE_QUERY_PARAMS)
            }))
        || has_form_body_change(text)
        || (gates.password && has_password_assignment_match(text))
        || (gates.config && has_config_assignment_match(text))
}

fn has_credential_pattern_change(text: &str) -> bool {
    let gates = compute_credential_gates(text);
    has_direct_credential_match(text, &gates) || has_url_or_field_credential_match(text, &gates)
}

/// Whether the default Hermes policy masks a credential in `text`. Personal data does not count.
pub fn holds_credential(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    if has_credential_pattern_change(text) {
        return true;
    }
    hermes_core::secret_values::find(text).is_some()
}

/// Apply the default Hermes secret redaction policy to text.
pub fn redact_sensitive_text<T: ToString>(text: T) -> String {
    let input = text.to_string();
    match redact_builtin_cow(&input) {
        Cow::Borrowed(_) => input,
        Cow::Owned(redacted) => redacted,
    }
}

// ---------------------------------------------------------------------------
// Sensitive file path patterns
// ---------------------------------------------------------------------------

/// Patterns that indicate a file path contains sensitive data.
static SENSITIVE_FILE_PATTERNS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    vec![
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        "credentials",
        "secrets",
        "secret_key",
        "private_key",
        "id_rsa",
        "id_ed25519",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        "password",
        "passwd",
        "shadow",
        "htpasswd",
        ".htpasswd",
        "aws_credentials",
        ".aws/credentials",
        "service_account",
        "gcloud",
        "kubeconfig",
    ]
});

// ---------------------------------------------------------------------------
// Redactor
// ---------------------------------------------------------------------------

/// Redacts sensitive data from text and messages.
#[derive(Debug, Clone)]
pub struct Redactor {
    pub patterns: Arc<[RedactionPattern]>,
}

impl Redactor {
    /// Create a new redactor with built-in patterns.
    pub fn new() -> Self {
        Self {
            patterns: Arc::clone(&BUILTIN_PATTERNS),
        }
    }

    /// Create a redactor with no patterns (pass-through).
    pub fn empty() -> Self {
        Self {
            patterns: Arc::clone(&EMPTY_PATTERNS),
        }
    }

    /// Add a custom redaction pattern.
    pub fn add_pattern(&mut self, pattern: RedactionPattern) {
        let mut patterns = self.patterns.to_vec();
        patterns.push(pattern);
        self.patterns = Arc::from(patterns);
    }

    /// Redact sensitive data from a text string.
    pub fn redact(&self, text: &str) -> String {
        if self.patterns.is_empty() {
            return text.to_string();
        }
        if Arc::ptr_eq(&self.patterns, &BUILTIN_PATTERNS) {
            return redact_builtin_cow(text).into_owned();
        }

        let uses_builtins = has_builtin_patterns(&self.patterns);
        let mut result = if uses_builtins {
            redact_builtin_cow(text)
        } else {
            Cow::Borrowed(text)
        };

        for pattern in self.patterns.iter() {
            if uses_builtins && is_builtin_pattern(pattern) {
                continue;
            }
            if let Cow::Owned(replaced) = pattern
                .regex
                .replace_all(&result, pattern.replacement.as_str())
            {
                result = Cow::Owned(replaced);
            }
        }
        result.into_owned()
    }

    /// Redact sensitive data from a message, returning a new message.
    ///
    /// Only redacts the content field; preserves role, tool_calls, etc.
    pub fn redact_message(&self, message: &Message) -> Message {
        Message {
            role: message.role,
            content: message.content.as_ref().map(|c| self.redact(c)),
            tool_calls: message.tool_calls.clone(),
            tool_call_id: message.tool_call_id.clone(),
            name: message.name.clone(),
            reasoning_content: message.reasoning_content.as_ref().map(|c| self.redact(c)),
            anthropic_content_blocks: message.anthropic_content_blocks.clone(),
            cache_control: message.cache_control.clone(),
        }
    }

    /// Redact an entire conversation (list of messages).
    pub fn redact_messages(&self, messages: &[Message]) -> Vec<Message> {
        messages.iter().map(|m| self.redact_message(m)).collect()
    }

    /// Check if a file path is likely to contain sensitive data.
    pub fn is_sensitive_file(path: &str) -> bool {
        if path.is_ascii() {
            let bytes = path.as_bytes();
            return SENSITIVE_FILE_PATTERNS.iter().any(|pattern| {
                let needle = pattern.as_bytes();
                bytes
                    .windows(needle.len())
                    .any(|window| window.eq_ignore_ascii_case(needle))
            });
        }
        let lower = path.to_lowercase();
        SENSITIVE_FILE_PATTERNS.iter().any(|p| lower.contains(p))
    }
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_core::MessageRole;

    #[test]
    fn a_credential_is_told_from_personal_data() {
        assert!(holds_credential(&format!(
            "my key is sk-{}",
            "a1b2".repeat(8)
        )));
        assert!(!holds_credential("call +61412345678"));
        assert!(!holds_credential(""));
    }

    #[test]
    fn test_redact_api_key() {
        let redactor = Redactor::new();
        let text = "My key is sk-abc123def456ghi789jkl012mno345";
        let result = redactor.redact(text);
        assert!(result.contains("sk-abc"));
        assert!(result.contains("..."));
        assert!(!result.contains("def456ghi789"));
    }

    #[test]
    fn test_redact_email() {
        let redactor = Redactor::new();
        let text = "Contact me at user@example.com for details";
        let result = redactor.redact(text);
        assert!(result.contains("[REDACTED_EMAIL]"));
        assert!(!result.contains("user@example.com"));
    }

    #[test]
    fn test_redact_phone() {
        let redactor = Redactor::new();
        let text = "Call me at 555-123-4567";
        let result = redactor.redact(text);
        assert!(result.contains("[REDACTED_PHONE]"));
    }

    #[test]
    fn signal_phone_numbers_in_any_digits_are_masked() {
        assert_eq!(redact_builtin_text("+61412345678"), "+614****5678");
        // Devanagari digits are 3 bytes each, so byte offsets split them.
        assert_eq!(
            redact_builtin_text("+9\u{0967}\u{0968}\u{0969}\u{096A}\u{096B}\u{096C}\u{096D}"),
            "+9\u{0967}\u{0968}****\u{096A}\u{096B}\u{096C}\u{096D}"
        );
    }

    #[test]
    fn test_redact_credit_card() {
        let redactor = Redactor::new();
        let text = "Card: 4111 1111 1111 1111";
        let result = redactor.redact(text);
        assert!(result.contains("[REDACTED_CC]"));
    }

    #[test]
    fn test_redact_ipv4() {
        let redactor = Redactor::new();
        let text = "Server at 192.168.1.100 is down";
        let result = redactor.redact(text);
        assert!(result.contains("[REDACTED_IP]"));
        assert!(!result.contains("192.168.1.100"));
    }

    #[test]
    fn test_redact_password() {
        let redactor = Redactor::new();
        let text = "password = mysecretpassword123";
        let result = redactor.redact(text);
        assert!(result.contains("[REDACTED_PASSWORD]"));
        assert!(!result.contains("mysecretpassword123"));
    }

    #[test]
    fn test_redact_telegram_bot_token() {
        let redactor = Redactor::new();
        let text = "TELEGRAM_BOT_TOKEN=123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcd1234";
        let result = redactor.redact(text);
        assert!(result.contains("TELEGRAM_BOT_TOKEN="));
        assert!(!result.contains("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcd1234"));

        let fixture = format!("bot00000000:{}", "z".repeat(34));
        let path = format!("/{fixture}/getMe");
        assert_eq!(redactor.redact(&path), "/bot00000000:***/getMe");
    }

    #[test]
    fn test_redact_message() {
        let redactor = Redactor::new();
        let msg = Message::user(
            "My email is test@example.com and my key is sk-abc123def456ghi789jkl012mno345",
        );
        let redacted = redactor.redact_message(&msg);
        assert_eq!(redacted.role, MessageRole::User);
        let content = redacted.content.unwrap();
        assert!(content.contains("[REDACTED_EMAIL]"));
        assert!(!content.contains("def456ghi789"));
    }

    #[test]
    fn redact_conversation_preserves_order_and_masks_reasoning() {
        let mut assistant = Message::assistant("Fixture response");
        assistant.reasoning_content = Some("reviewer@example.test".to_string());
        let original = [Message::user("Contact author@example.test"), assistant];

        let redacted = Redactor::default().redact_messages(&original);
        assert_eq!(redacted.len(), original.len());
        let user = &redacted[0];
        let assistant = &redacted[1];
        assert_eq!(user.role, MessageRole::User);
        assert_eq!(user.content.as_deref(), Some("Contact [REDACTED_EMAIL]"));
        assert_eq!(assistant.role, MessageRole::Assistant);
        assert_eq!(assistant.content.as_deref(), Some("Fixture response"));
        assert_eq!(
            assistant.reasoning_content.as_deref(),
            Some("[REDACTED_EMAIL]")
        );
        assert_eq!(
            original[1].reasoning_content.as_deref(),
            Some("reviewer@example.test")
        );
    }

    #[test]
    fn test_redact_known_vendor_prefixes() {
        let redactor = Redactor::new();
        let slack_token = format!("{}-{}-{}", "xoxb", "0".repeat(12), "a".repeat(14));
        let text = format!(
            "{} {}",
            concat!(
                "ghp_abc123def456ghi789jkl ",
                "github_pat_abc123def456ghi789jklmno ",
                "AIzaSyB-abc123def456ghi789jklmno012345 ",
                "pplx-abcdef123456789012345 ",
                "fal_abc123def456ghi789jkl ",
                "sk_abc123def456ghi789jklmnopqrstu ",
                "tvly-ABCdef123456789GHIJKL0000 ",
                "exa_XYZ789abcdef000000000000000"
            ),
            slack_token
        );
        let result = redactor.redact(&text);
        assert!(!result.contains("abc123def456"));
        assert!(!result.contains("aaaaaaaaaaaaaa"));
        assert!(!result.contains("ABCdef123456789"));
        assert!(!result.contains("XYZ789abcdef"));
    }

    #[test]
    fn test_short_secret_is_fully_masked() {
        let result = redact_sensitive_text("key=sk-short1234567");
        assert!(result.contains("***"));
        assert!(!result.contains("short1234567"));
    }

    #[test]
    fn test_json_auth_jwt_and_discord_redaction() {
        // Split so secret scanners do not read the placeholder key as a real one.
        let fake_key_json = concat!(r#"{"apiKey": "sk-proj-"#, r#"abc123def456ghi789jkl012"}"#);
        let json = redact_sensitive_text(fake_key_json);
        assert!(!json.contains("abc123def456"));

        let auth = redact_sensitive_text("authorization: bearer mytoken123456789012345678");
        assert!(auth.contains("authorization: bearer"));
        assert!(!auth.contains("mytoken12345"));

        let jwt = redact_sensitive_text(
            "Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghij",
        );
        assert!(jwt.contains("Token:"));
        assert!(!jwt.contains("eyJzdWIi"));
        assert!(!jwt.contains("abc123def456"));

        assert_eq!(
            redact_sensitive_text("Hello <@222589316709220353>"),
            "Hello <@***>"
        );
        assert_eq!(
            redact_sensitive_text("Ping <@!1331549159177846844>"),
            "Ping <@!***>"
        );
        assert_eq!(redact_sensitive_text("<@12345>"), "<@12345>");
    }

    #[test]
    fn test_url_query_userinfo_and_form_redaction() {
        let oauth = redact_sensitive_text(
            "GET https://api.example.com/oauth/cb?code=abc123xyz789&state=csrf_ok&flag",
        );
        assert!(oauth.contains("code=***"));
        assert!(oauth.contains("state=csrf_ok&flag"));
        assert!(!oauth.contains("abc123xyz789"));

        let query =
            redact_sensitive_text("https://example.com/cb?token_count=42&session_id=xyz&foo=bar");
        assert!(query.contains("token_count=42"));
        assert!(query.contains("session_id=xyz"));

        let userinfo = redact_sensitive_text("https://user:supersecretpw@host.example.com/path");
        assert!(userinfo.contains("https://user:***@host.example.com"));
        assert!(!userinfo.contains("supersecretpw"));

        let db = redact_sensitive_text("postgres://admin:dbpass@db.internal:5432/app");
        assert!(db.contains("postgres://admin:***@db.internal"));
        assert!(!db.contains("dbpass"));

        let form = redact_sensitive_text("password=mysecret&username=bob&token=opaqueValue");
        assert!(form.contains("password=***"));
        assert!(form.contains("token=***"));
        assert!(form.contains("username=bob"));
        assert!(!form.contains("mysecret"));
        assert!(!form.contains("opaqueValue"));

        let sentence = "I have password=foo and other things";
        assert_eq!(redact_sensitive_text(sentence), sentence);
    }

    #[test]
    fn test_sensitive_file_detection() {
        assert!(Redactor::is_sensitive_file(".env"));
        assert!(Redactor::is_sensitive_file("config/.env.local"));
        assert!(Redactor::is_sensitive_file("/home/user/.ssh/id_rsa"));
        assert!(Redactor::is_sensitive_file("secrets/production.yaml"));
        assert!(Redactor::is_sensitive_file("credentials.json"));
        assert!(Redactor::is_sensitive_file("server.key"));
        assert!(!Redactor::is_sensitive_file("src/main.rs"));
        assert!(!Redactor::is_sensitive_file("README.md"));
        assert!(!Redactor::is_sensitive_file("Cargo.toml"));
    }

    #[test]
    fn test_custom_pattern() {
        let pattern = RedactionPattern {
            name: "custom_id".into(),
            regex: Regex::new(r#"CUSTOM-\d{5}"#).unwrap(),
            replacement: "[REDACTED_ID]".into(),
        };
        let encoded = serde_json::to_value(pattern).unwrap();
        assert_eq!(encoded["regex"], r"CUSTOM-\d{5}");

        let mut redactor = Redactor::empty();
        redactor.add_pattern(serde_json::from_value(encoded).unwrap());
        assert_eq!(
            redactor.redact("My ID is CUSTOM-12345"),
            "My ID is [REDACTED_ID]"
        );
    }

    #[test]
    fn custom_pattern_rejects_an_invalid_regex() {
        let decoded = serde_json::from_value::<RedactionPattern>(serde_json::json!({
            "name": "custom_id",
            "regex": "[",
            "replacement": "[REDACTED_ID]",
        }));
        assert!(decoded.is_err());
    }

    #[test]
    fn a_loaded_secret_value_is_masked_whatever_its_shape() {
        // Made up; it matches no secret pattern, only the loaded value.
        let value = "plain-words-cobalt-quartz";
        std::env::set_var("REFORMED_REDACT_TEST_TOKEN", value);
        let free = redact_sensitive_text(format!("the reply was {value}, then done"));
        let redactor = Redactor::new().redact(&format!("value: {value}"));
        std::env::remove_var("REFORMED_REDACT_TEST_TOKEN");

        for out in [&free, &redactor] {
            assert!(!out.contains(value), "{out}");
        }
        assert!(free.contains("the reply was"), "{free}");
        assert!(free.contains("then done"), "{free}");
    }

    #[test]
    fn a_secret_loaded_from_config_yaml_is_masked() {
        // Made up; given literally in config.yaml, never in the environment.
        let value = "made-up-config-key-velvet-otter";
        let home = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            home.path().join("config.yaml"),
            format!("llm_providers:\n  custom:\n    api_key: {value}\n"),
        )
        .expect("write config");

        hermes_config::load_config(Some(home.path().to_string_lossy().as_ref()))
            .expect("load config");

        let out = redact_sensitive_text(format!("key {value} here"));
        assert!(!out.contains(value), "{out}");
    }

    #[test]
    fn test_empty_redactor() {
        let redactor = Redactor::empty();
        let text = "Nothing to redact here";
        assert_eq!(redactor.redact(text), text);
    }
}
