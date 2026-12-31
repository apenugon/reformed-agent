// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::sync::Mutex;

use super::*;
use crate::sync::MutexExt;
use serde_json::json;

static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

struct EnvRestoreGuard {
    key: String,
    previous: Option<std::ffi::OsString>,
}

impl EnvRestoreGuard {
    fn capture(key: &str) -> Self {
        Self {
            key: key.to_string(),
            previous: std::env::var_os(key),
        }
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(prev) => std::env::set_var(&self.key, prev),
            None => std::env::remove_var(&self.key),
        }
    }
}

fn reference_is_secret_name(name: &str) -> bool {
    let words: Vec<String> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    let Some(last) = words.last() else {
        return false;
    };
    let joined = words.join("_");
    let names_an_identifier = joined == "HERMES_SESSION_KEY"
        || joined
            .strip_prefix("GIT_CONFIG_KEY_")
            .is_some_and(|index| index.bytes().all(|b| b.is_ascii_digit()));
    if names_an_identifier
        || matches!(
            last.as_str(),
            "PATH"
                | "FILE"
                | "DIR"
                | "ENV"
                | "URL"
                | "ID"
                | "ENDPOINT"
                | "TYPE"
                | "SECONDS"
                | "STDOUT"
                | "AT"
                | "IN"
        )
    {
        return false;
    }
    matches!(last.as_str(), "PASS" | "AUTH" | "AUTHORIZATION" | "COOKIE")
        || (last == "PWD" && words.len() > 1)
        || words.iter().any(|word| {
            matches!(
                word.as_str(),
                "PASSWD" | "PASSPHRASE" | "CREDENTIAL" | "CREDENTIALS" | "PAT"
            ) || ["KEY", "TOKEN", "SECRET", "PASSWORD"]
                .iter()
                .any(|suffix| word.ends_with(suffix))
        })
}

#[test]
fn is_secret_name_zero_alloc_matches_reference_for_utf8_and_utf16() {
    let cases = [
        "",
        "___---...",
        "API_KEY_",
        "API_KEY_TOKEN",
        "_api_key_",
        "HERMES_SESSION_KEY",
        "hermes-session.key",
        "MY_HERMES_SESSION_KEY",
        "GIT_CONFIG_KEY",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_KEY_12",
        "git-config-key-999",
        "GIT_CONFIG_KEY_FOO",
        "GIT_CONFIG_KEY_0_1",
        "PWD",
        "MYSQL_PWD",
        "OLDPWD",
        "PASS",
        "SMTP_PASS",
        "AUTH",
        "AUTHORIZATION",
        "COOKIE",
        "USER_PASSWD_X",
        "USER_PASSPHRASE_X",
        "USER_CREDENTIAL_X",
        "USER_CREDENTIALS_X",
        "USER_PAT_X",
        "TOKEN_PATH",
        "TOKEN_FILE",
        "TOKEN_DIR",
        "TOKEN_ENV",
        "TOKEN_URL",
        "TOKEN_ID",
        "TOKEN_ENDPOINT",
        "TOKEN_TYPE",
        "TOKEN_SECONDS",
        "TOKEN_STDOUT",
        "TOKEN_AT",
        "TOKEN_IN",
        "clé_api_key",
        "日本語",
        "a_b_c_d_e_token",
    ];
    for name in cases {
        let expected = reference_is_secret_name(name);
        assert_eq!(is_secret_name(name), expected, "utf8 mismatch for {name:?}");
        let utf16: Vec<u16> = name.encode_utf16().collect();
        assert_eq!(
            is_secret_name_units(&utf16),
            expected,
            "utf16 mismatch for {name:?}"
        );
    }
}

#[test]
fn parse_utf16_env_block_handles_secrets_drive_vars_malformed_and_surrogates() {
    let mut block: Vec<u16> = Vec::new();
    for entry in [
        "PATH=C:\\Windows",
        "=C:=C:\\workspace",
        "MALFORMED_WITHOUT_EQUALS",
        "TEST_UTF16_API_KEY=made-up-utf16-secret-101",
        "TEST_UTF16_AUTH=Bearer made-up-utf16-bearer-202",
    ] {
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    // Invalid UTF-16 surrogate in name and in value must be skipped safely.
    let mut bad_key: Vec<u16> = "BAD_".encode_utf16().collect();
    bad_key.push(0xd800);
    bad_key.extend("_API_KEY=made-up-surrogate-key-303".encode_utf16());
    block.extend(bad_key);
    block.push(0);

    let mut bad_val: Vec<u16> = "BAD_VAL_TOKEN=".encode_utf16().collect();
    bad_val.extend("made-up-surrogate-val-".encode_utf16());
    bad_val.push(0xd800);
    block.extend(bad_val);
    block.push(0);

    let parsed = parse_utf16_env_block(&block);
    assert!(
        parsed
            .iter()
            .any(|(k, v)| k == "TEST_UTF16_API_KEY" && v == "made-up-utf16-secret-101"),
        "expected valid UTF-16 secret key to be parsed: {parsed:?}"
    );
    assert!(
        parsed
            .iter()
            .any(|(k, v)| k == "TEST_UTF16_AUTH" && v == "made-up-utf16-bearer-202"),
        "expected bare bearer token from UTF-16 env block: {parsed:?}"
    );
    assert!(
        !parsed
            .iter()
            .any(|(k, _)| k.contains("BAD_") || k == "PATH"),
        "surrogate or non-secret entries must not be collected: {parsed:?}"
    );
    assert!(parse_utf16_env_block(&[]).is_empty());
}

#[cfg(windows)]
#[test]
fn win_env_block_handles_null_misaligned_empty_unterminated_and_live_environment() {
    // SAFETY: null pointer is explicitly handled without dereferencing or freeing.
    let null_block = unsafe {
        win_env::EnvBlock::from_raw_bounded(
            std::ptr::null_mut(),
            true,
            win_env::MAX_ENV_BLOCK_UNITS,
        )
    };
    assert!(null_block.as_slice().is_none());

    let misaligned_ptr = std::ptr::without_provenance_mut::<u16>(1);
    // SAFETY: misaligned pointer is rejected before any dereference and `owned` is false.
    let misaligned_block =
        unsafe { win_env::EnvBlock::from_raw_bounded(misaligned_ptr, false, 16) };
    assert!(misaligned_block.as_slice().is_none());

    let mut empty = [0u16, 0u16];
    // SAFETY: `empty` is a valid double-NUL-terminated stack slice and `owned` is false.
    let empty_block = unsafe { win_env::EnvBlock::from_raw_bounded(empty.as_mut_ptr(), false, 2) };
    assert_eq!(empty_block.as_slice(), Some(&[][..]));

    // A block lacking a terminating double-NUL within the bound must return None (safe fallback).
    let mut unterminated = [u16::from(b'A'), u16::from(b'='), u16::from(b'1'), 0u16];
    // SAFETY: `unterminated` is valid and readable for 4 code units and `owned` is false.
    let capped = unsafe {
        win_env::EnvBlock::from_raw_bounded(unterminated.as_mut_ptr(), false, unterminated.len())
    };
    assert!(capped.as_slice().is_none());

    let live = win_env::EnvBlock::read();
    assert!(live.as_slice().is_some_and(|s| !s.is_empty()));
    assert!(!collect_env_secrets().is_empty() || std::env::vars_os().count() > 0);
}

#[test]
fn dynamic_env_set_var_and_remove_var_are_detected_immediately() {
    let _lock = ENV_TEST_LOCK.lock_or_recover();
    let var = "HERMES_DYNAMIC_ENV_CACHE_TEST_API_KEY";
    let plain_var = "HERMES_DYNAMIC_ENV_CACHE_PLAIN_NOTE";
    assert!(is_secret_name(var));
    assert!(!is_secret_name(plain_var));
    let secret_v1 = "made-up-dynamic-env-secret-alpha-111";
    let secret_v2 = "made-up-dynamic-env-secret-beta-222";

    let _clean_secret = EnvRestoreGuard::capture(var);
    std::env::remove_var(var);
    let _clean_note = EnvRestoreGuard::capture(plain_var);
    std::env::remove_var(plain_var);

    assert_eq!(find(secret_v1), None, "secret_v1 must not exist before set");
    assert_eq!(
        mask(&format!("pre {secret_v1} post")),
        format!("pre {secret_v1} post")
    );

    std::env::set_var(var, secret_v1);
    assert_eq!(
        find(&format!("leak {secret_v1}")).as_deref(),
        Some(var),
        "newly set env secret must be found immediately"
    );
    assert_eq!(
        mask(&format!("leak {secret_v1}")),
        "leak ***",
        "newly set env secret must be masked immediately"
    );
    assert_eq!(
        find_in_json(&json!({"nested": {"arg": format!("x={secret_v1}")}})).as_deref(),
        Some(var)
    );
    assert!(known().iter().any(|(k, v)| k == var && v == secret_v1));

    // Mutating an unrelated non-secret env var must preserve masking and avoid rebuilding matcher.
    let mut reused = false;
    for attempt in 0..4 {
        let reg_before = REGISTERED_VERSION.load(Ordering::Acquire);
        let compiled_before_note = compiled_secrets();
        std::env::set_var(plain_var, format!("ordinary-plain-value-{attempt}"));
        let compiled_after_note = compiled_secrets();
        if REGISTERED_VERSION.load(Ordering::Acquire) == reg_before {
            assert!(
                Arc::ptr_eq(&compiled_before_note, &compiled_after_note),
                "non-secret env change should reuse compiled secret matcher"
            );
            reused = true;
            break;
        }
    }
    assert!(
        reused,
        "expected stable REGISTERED_VERSION during non-secret env mutation check"
    );
    assert_eq!(mask(&format!("still {secret_v1}")), "still ***");

    // Updating the env secret must mask the new value and stop masking the removed old value.
    std::env::set_var(var, secret_v2);
    assert_eq!(find(secret_v2).as_deref(), Some(var));
    assert_eq!(mask(&format!("new {secret_v2}")), "new ***");
    assert_eq!(
        find(secret_v1),
        None,
        "replaced env secret must stop matching"
    );

    // Removing the env secret must stop masking it immediately.
    std::env::remove_var(var);
    assert_eq!(
        find(secret_v2),
        None,
        "removed env secret must stop matching"
    );
    assert_eq!(
        mask(&format!("after {secret_v2}")),
        format!("after {secret_v2}")
    );
}
