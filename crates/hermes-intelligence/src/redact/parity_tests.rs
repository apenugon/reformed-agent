// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Differential parity, boundary, Unicode, adversarial, and large-payload tests
//! for zero-allocation redaction fast paths.

use std::borrow::Cow;
use std::sync::Arc;

use regex::Regex;

use super::au_tfn;
use super::credential_fields::{
    mask_token, redact_config_assignments, redact_env_assignments, redact_json_fields,
    redact_password_assignments,
};
use super::{
    holds_credential, may_have_ipv4, may_have_signal_phone, may_have_telegram_token,
    redact_builtin_cow, redact_sensitive_text, scan_ascii_phone_and_cc, RedactionPattern, Redactor,
    AUTH_HEADER_RE, CREDIT_CARD_RE, DB_CONNSTR_RE, DISCORD_MENTION_RE, EMAIL_RE, ESCAPED_PREFIX_RE,
    FORM_BODY_RE, HTTP_REQUEST_TARGET_QUERY_RE, IPV4_RE, JWT_RE, PHONE_RE, PREFIX_RE,
    PRIVATE_KEY_RE, SENSITIVE_BODY_KEYS, SENSITIVE_QUERY_PARAMS, SIGNAL_PHONE_RE, TELEGRAM_RE,
    URL_USERINFO_RE, URL_WITH_QUERY_RE,
};

fn ref_redact_query_string(query: &str, sensitive_keys: &[&str]) -> String {
    query
        .split('&')
        .map(|pair| {
            let Some((key, _)) = pair.split_once('=') else {
                return pair.to_string();
            };
            if sensitive_keys.iter().any(|k| k.eq_ignore_ascii_case(key)) {
                format!("{key}=***")
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn ref_redact_credentials(text: &str) -> String {
    let masked = hermes_core::secret_values::mask(text);
    let mut r = ESCAPED_PREFIX_RE
        .replace_all(&masked, |c: &regex::Captures<'_>| {
            format!("{}{}", &c[1], mask_token(&c[2]))
        })
        .into_owned();
    r = PREFIX_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            format!("{}{}", &c[1], mask_token(&c[2]))
        })
        .into_owned();
    r = redact_env_assignments(&r).into_owned();
    r = redact_json_fields(&r).into_owned();
    r = AUTH_HEADER_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            format!("{}{}", &c[1], mask_token(&c[2]))
        })
        .into_owned();
    r = TELEGRAM_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            let bot = c.get(1).map_or("", |m| m.as_str());
            format!("{bot}{}:***", &c[2])
        })
        .into_owned();
    r = PRIVATE_KEY_RE
        .replace_all(&r, "[REDACTED PRIVATE KEY]")
        .into_owned();
    r = DB_CONNSTR_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            format!("{}***{}", &c[1], &c[3])
        })
        .into_owned();
    r = JWT_RE
        .replace_all(&r, |c: &regex::Captures<'_>| mask_token(&c[0]))
        .into_owned();
    r = URL_WITH_QUERY_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            let frag = c.get(5).map_or("", |m| m.as_str());
            format!(
                "{}://{}{}?{}{frag}",
                &c[1],
                &c[2],
                &c[3],
                ref_redact_query_string(&c[4], SENSITIVE_QUERY_PARAMS),
            )
        })
        .into_owned();
    r = URL_USERINFO_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            format!("{}://{}:***@", &c[1], &c[2])
        })
        .into_owned();
    r = HTTP_REQUEST_TARGET_QUERY_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            format!(
                "{}?{}",
                &c[1],
                ref_redact_query_string(&c[2], SENSITIVE_QUERY_PARAMS),
            )
        })
        .into_owned();
    if !r.is_empty() && !r.contains('\n') && r.contains('&') {
        let trimmed = r.trim();
        if FORM_BODY_RE.is_match(trimmed) {
            r = ref_redact_query_string(trimmed, SENSITIVE_BODY_KEYS);
        }
    }
    r = redact_password_assignments(&r).into_owned();
    redact_config_assignments(&r).into_owned()
}

fn ref_redact_all(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut r = ref_redact_credentials(text);
    r = DISCORD_MENTION_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            if c[0].contains('!') {
                "<@!***>".to_string()
            } else {
                "<@***>".to_string()
            }
        })
        .into_owned();
    r = SIGNAL_PHONE_RE
        .replace_all(&r, |c: &regex::Captures<'_>| {
            let phone: Vec<char> = c[0].chars().collect();
            let keep = if phone.len() <= 8 { 2 } else { 4 };
            let head: String = phone[..keep].iter().collect();
            let tail: String = phone[phone.len() - keep..].iter().collect();
            format!("{head}****{tail}")
        })
        .into_owned();
    r = CREDIT_CARD_RE.replace_all(&r, "[REDACTED_CC]").into_owned();
    r = EMAIL_RE.replace_all(&r, "[REDACTED_EMAIL]").into_owned();
    r = au_tfn::redact_au_tfns(&r).into_owned();
    r = PHONE_RE.replace_all(&r, "[REDACTED_PHONE]").into_owned();
    IPV4_RE.replace_all(&r, "[REDACTED_IP]").into_owned()
}

fn build_all_prefix_samples() -> Vec<String> {
    let tail12 = "AbCdEf012345";
    let tail32 = "AbCdEf0123456789GhIjKl0123456789";
    let mut samples: Vec<String> = [
        "sk-",
        "ghp_",
        "github_pat_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "pplx-",
        "fal_",
        "fc-",
        "bb_live_",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "SG.",
        "hf_",
        "r8_",
        "npm_",
        "pypi-",
        "dop_v1_",
        "doo_v1_",
        "am_",
        "sk_",
        "tvly-",
        "exa_",
        "gsk_",
        "syt_",
        "retaindb_",
        "hsk-",
        "mem0_",
        "brv_",
        "glpat-",
    ]
    .into_iter()
    .map(|prefix| format!("val={prefix}{tail12}"))
    .collect();
    samples.push(format!("google AIza{tail32}"));
    samples.push(format!("fernet gAAAA{tail32}"));
    samples.push(format!("aws AKIA{}", "A1B2C3D4E5F6G7H8"));
    samples.push(format!("xai xai-{tail32}"));
    samples.push(format!("sts ASIA{}", "A1B2C3D4E5F6G7H8"));
    samples.push(format!("wh whsec_{}", "AbCdEf0123456789+/=="));
    samples.push(format!("slack xoxb-{tail12}"));
    samples.push(format!("slack xoxe.xoxb-{tail12}9"));
    samples.push(format!("slack xoxd-{tail12}%2B"));
    samples.push(format!("slack xapp-1-{tail12}"));
    samples.push(format!(r#"{{"s":"line\nxoxp-{tail12}"}}"#));
    samples
}

fn build_differential_corpus() -> Vec<String> {
    let mut corpus = build_all_prefix_samples();
    let key_label = ["RSA", "PRIVATE", "KEY"].join(" ");
    let pem = format!(
        "-----BEGIN {key_label}-----\nMIIEowIBAAKCAQEA0123456789abcdef\n-----END {key_label}-----"
    );
    let tg = format!("bot12345678:{}", "A".repeat(32));
    let tg_bare = format!("123456789:{}", "b_".repeat(16));
    let jwt = format!(
        "eyJ{}.eyJ{}.{}",
        "abcdefghijkl", "mnopqrstuvwx", "sig1234567890"
    );
    let cases = [
        "".to_string(),
        "plain clean log line without any credentials or pii".to_string(),
        "Authorization: Bearer ***".to_string(),
        "Authorization: Bearer short123".to_string(),
        "Authorization: Bearer verylongbearertokenvalue123456".to_string(),
        "Authorization: Bearer *** and Authorization: Bearer realtoken9876543210".to_string(),
        tg,
        tg_bare,
        format!("prefix {pem} suffix"),
        "postgres://admin:***@db.internal:5432/app".to_string(),
        format!(
            "{}://{}:{}@db.internal:5432/app",
            "postgres", "admin", "supersecret"
        ),
        "mongodb+srv://u:p\nw@cluster.example.net/db".to_string(),
        "a=postgres://user:pass\nword@host&token=secret123".to_string(),
        jwt,
        "https://example.com/path?page=1&sort=asc#top".to_string(),
        "https://example.com/path?token=***&page=1".to_string(),
        "https://example.com/path?access_token=liveSecret99&state=ok#frag".to_string(),
        "https://user:***@host.example.com/p".to_string(),
        "https://user:rawpass@host.example.com/p".to_string(),
        "GET /oauth/cb?code=liveCode99&state=ok HTTP/1.1".to_string(),
        "GET /oauth/cb?code=***&state=ok HTTP/1.1".to_string(),
        "GET /oauth/cb?page=1&limit=20 HTTP/1.1".to_string(),
        "a=1&b=2".to_string(),
        " a=1&b=2 ".to_string(),
        "password=***&username=bob".to_string(),
        "password=rawpass&username=bob&token=tok123".to_string(),
        "password: |\n  ***\n  ***\nother: visible\n".to_string(),
        "password: |\n  ***\n  secret_line\nother: visible\n".to_string(),
        "api_key: demo_secret_val\n".to_string(),
        "api_key: ***\n".to_string(),
        r#"{"api_key": "demo_val_1234", "ok": 1}"#.to_string(),
        r#"{"api_key": "***", "ok": 1}"#.to_string(),
        r#"{"port": 8080, "path": "/tmp/a"}"#.to_string(),
        "MY_SECRET=demo_secret_val".to_string(),
        "MY_SECRET=***".to_string(),
        "lower_API_KEY=not_uppercase_env".to_string(),
        "mypassword=not_word_start".to_string(),
        "password=demo_pass_value".to_string(),
        "password=***".to_string(),
        "Hello <@222589316709220353> and <@!1331549159177846844>".to_string(),
        "Short signal +1234567 and long +61412345678".to_string(),
        "Unicode signal +9\u{0967}\u{0968}\u{0969}\u{096A}\u{096B}\u{096C}".to_string(),
        "Unicode long +9\u{0967}\u{0968}\u{0969}\u{096A}\u{096B}\u{096C}\u{096D}".to_string(),
        "Card 4111-1111-1111-1111 and café 4111 2222 3333 4444".to_string(),
        "Call 555-123-4567 and café 555-987-6543".to_string(),
        "Host 192.168.1.100 and café 10.0.0.1 and v1.2.3 and 3.14".to_string(),
        "Contact user@example.com and café user2@example.org".to_string(),
        "TFN: 123456782 and TFN: 123456783 and ref 123456782".to_string(),
        "café.rs with 1.2a.3.4 and 1..2.3.4.5".to_string(),
        "near-miss colons 1234567:abc 12345678:short 12345678:aaaaaaaaaaaaaaaaaaaaaaaaaaaa!a"
            .to_string(),
        "near-miss plus +01234567 +abc12345 +123456".to_string(),
        "near-miss digits 2026-12-31T10:15:30Z 123456789 (123) 456-789".to_string(),
        "overlapping TFN: 123456782 0412 345 678 and user+TFN-123456782@example.com".to_string(),
        "café ключ=значение without secrets".to_string(),
        "café MY_TOKEN=пароль123456789012345".to_string(),
        "xoxb-sk-1234567890abcdef".to_string(),
        "foosk-0123456789abcdef".to_string(),
        "my_pin: 987654".to_string(),
        " xoxb-0123456789abcdef".to_string(),
        ".1.2.3.4".to_string(),
    ];
    corpus.extend(cases);
    corpus
}

#[test]
fn differential_parity_matches_reference_across_full_corpus() {
    let redactor = Redactor::new();
    for case in build_differential_corpus() {
        let expected_redact = ref_redact_all(&case);
        let expected_holds = ref_redact_credentials(&case) != case;

        assert_eq!(
            redact_sensitive_text(&case),
            expected_redact,
            "redact_sensitive_text mismatch for {case:?}"
        );
        assert_eq!(
            redactor.redact(&case),
            expected_redact,
            "Redactor::redact mismatch for {case:?}"
        );
        assert_eq!(
            holds_credential(&case),
            expected_holds,
            "holds_credential mismatch for {case:?}"
        );
    }
}

#[test]
fn clean_and_already_masked_inputs_borrow_without_allocating() {
    let clean_inputs = [
        "",
        "plain clean text without symbols",
        "2026-12-31T10:15:30Z INFO worker step=42 module=src/context.rs msg=\"ok\"\n",
        "https://example.com/items?page=2&sort=asc",
        "GET /items?page=2&sort=asc HTTP/1.1",
        "Authorization: Bearer ***",
        "postgres://admin:***@db.internal:5432/app",
        "https://user:***@host.example.com/path",
        "a=1&b=2",
        "password=***&user=bob",
        "password: |\n  ***\nother: ok\n",
        r#"{"port": 8080, "path": "/tmp/a"}"#,
        "TFN: 123456783",
        "café plain text without secrets",
    ];
    for input in clean_inputs {
        let out = redact_builtin_cow(input);
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "expected zero-alloc Borrowed for clean input {input:?}, got Owned({out:?})"
        );
        assert!(
            !holds_credential(input),
            "unexpected credential in {input:?}"
        );
    }
}

#[test]
fn prefilter_helpers_cover_short_boundary_and_unicode_cases() {
    assert!(!may_have_telegram_token("short:123"));
    assert!(!may_have_telegram_token(&format!(
        "1234567:{}",
        "a".repeat(35)
    )));
    assert!(!may_have_telegram_token(&format!(
        "12345678:{}",
        "a".repeat(29)
    )));
    assert!(!may_have_telegram_token(&format!(
        "1234567a:{}",
        "a".repeat(35)
    )));
    assert!(!may_have_telegram_token(&format!(
        "12345678:!{}",
        "a".repeat(35)
    )));
    assert!(!may_have_telegram_token(&format!(
        "12345678:{}!{}",
        "a".repeat(15),
        "a".repeat(15)
    )));
    assert!(!may_have_telegram_token(&format!(
        "a2345678:{}",
        "a".repeat(35)
    )));
    assert!(may_have_telegram_token(&format!(
        "12345678:{}",
        "a".repeat(30)
    )));

    assert!(!may_have_signal_phone("+123456"));
    assert!(!may_have_signal_phone("+012345678"));
    assert!(!may_have_signal_phone("+abc123456"));
    assert!(may_have_signal_phone("+1234567"));

    assert!(!may_have_ipv4("1.2.3."));
    assert!(!may_have_ipv4(".123456"));
    assert!(may_have_ipv4(".1.2.3.4"));
    assert!(!may_have_ipv4("src/context.rs"));
    assert!(!may_have_ipv4("v1.2.3-rc1"));
    assert!(!may_have_ipv4("1.2a.3.4.5"));
    assert!(!may_have_ipv4("1.2.3a.4"));
    assert!(!may_have_ipv4("1.2.3.a"));
    assert!(may_have_ipv4("1.2.3.4"));
    assert!(may_have_ipv4("192.168.100.255"));
    assert!(!may_have_ipv4("café.example.rs"));
    assert!(may_have_ipv4("café 1.2.3.4"));

    assert_eq!(scan_ascii_phone_and_cc(b"123456789"), (false, false));
    assert_eq!(scan_ascii_phone_and_cc(b"2026-12-31"), (false, false));
    assert_eq!(scan_ascii_phone_and_cc(b"555-123-4567"), (false, true));
    assert_eq!(
        scan_ascii_phone_and_cc(b"4111 1111 1111 1111"),
        (true, true)
    );
}

#[test]
fn redactor_shares_builtin_arc_and_supports_custom_and_unicode_paths() {
    let first = Redactor::new();
    let second = Redactor::new();
    assert!(Arc::ptr_eq(&first.patterns, &second.patterns));
    assert!(Arc::ptr_eq(&first.patterns, &first.clone().patterns));

    let empty_a = Redactor::empty();
    let empty_b = Redactor::empty();
    assert!(Arc::ptr_eq(&empty_a.patterns, &empty_b.patterns));

    let mut with_custom = Redactor::new();
    with_custom.add_pattern(RedactionPattern {
        name: "ticket".into(),
        regex: Regex::new(r"TICKET-\d{4}").expect("valid regex"),
        replacement: "[REDACTED_TICKET]".into(),
    });
    assert!(!Arc::ptr_eq(&first.patterns, &with_custom.patterns));
    assert_eq!(
        with_custom.redact("TICKET-1234 and user@example.com"),
        "[REDACTED_TICKET] and [REDACTED_EMAIL]"
    );
    assert_eq!(with_custom.redact("no matches here"), "no matches here");

    let mut custom_only = Redactor::empty();
    custom_only.add_pattern(RedactionPattern {
        name: "ticket".into(),
        regex: Regex::new(r"TICKET-\d{4}").expect("valid regex"),
        replacement: "[REDACTED_TICKET]".into(),
    });
    assert_eq!(custom_only.redact("user@example.com"), "user@example.com");
    assert_eq!(custom_only.redact("TICKET-9999"), "[REDACTED_TICKET]");

    assert!(Redactor::is_sensitive_file("/tmp/café/.env"));
    assert!(!Redactor::is_sensitive_file("/tmp/café/main.rs"));
    assert!(Redactor::is_sensitive_file("CONFIG/.ENV.LOCAL"));
}

#[test]
fn holds_credential_detects_registered_secret_value_without_pattern() {
    let secret = "plain-cobalt-registered-needle-77";
    hermes_core::secret_values::register("TEST_PARITY_NEEDLE_KEY", secret);
    assert!(holds_credential(&format!("plain log with {secret} inside")));
    assert!(!holds_credential("plain log with no registered secret"));
}

#[test]
fn large_clean_dirty_and_adversarial_payloads_redact_accurately() {
    let log_line = "2026-12-31T10:15:30Z INFO worker::executor step=42 status=ok module=crates/hermes-agent/src/context.rs latency_ms=12 items=256 msg=\"processed batch cleanly without anomalies\"\n";
    for &size in &[
        1024usize,
        10 * 1024,
        256 * 1024,
        1024 * 1024,
        4 * 1024 * 1024,
    ] {
        let mut clean = log_line.repeat(size / log_line.len() + 1);
        clean.truncate(size);
        assert!(
            matches!(redact_builtin_cow(&clean), Cow::Borrowed(_)),
            "expected zero-alloc Borrowed for clean {size} B payload"
        );
        assert!(!holds_credential(&clean));
    }

    let mut clean_4m = log_line.repeat((4 * 1024 * 1024) / log_line.len() + 1);
    clean_4m.truncate(4 * 1024 * 1024);
    let secret_tail = format!("{clean_4m}\nsk-proj-0123456789abcdef0123456789\n");
    let redacted_tail = redact_sensitive_text(&secret_tail);
    assert!(!redacted_tail.contains("0123456789abcdef"));
    assert!(redacted_tail.ends_with("sk-pro...6789\n"));
    assert!(holds_credential(&secret_tail));

    let chunk_size = (4 * 1024 * 1024) / 500;
    let filler = log_line.repeat(chunk_size / log_line.len());
    let mut interspersed = String::with_capacity(4 * 1024 * 1024 + 65_536);
    for i in 0..500 {
        interspersed.push_str(&filler);
        interspersed.push_str(&format!(
            "entry={i} key=sk-batch{i:04}abcdef0123456789 email=u{i}@example.com\n"
        ));
    }
    let redacted_many = redact_sensitive_text(&interspersed);
    assert!(!redacted_many.contains("abcdef0123456789"));
    assert!(!redacted_many.contains("@example.com"));
    assert_eq!(redacted_many.matches("[REDACTED_EMAIL]").count(), 500);
    assert!(holds_credential(&interspersed));

    let adversarial =
        "digits=1234-5678-9012 \"label\": 'value' path=a:b:c +012345 v1.2.3\n".repeat(4_000);
    assert!(matches!(redact_builtin_cow(&adversarial), Cow::Borrowed(_)));
    assert!(!holds_credential(&adversarial));

    let first = Redactor::new();
    for _ in 0..100 {
        let r = Redactor::new();
        assert!(Arc::ptr_eq(&first.patterns, &r.patterns));
    }
}
