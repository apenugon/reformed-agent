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
fn a_sent_key_is_masked_whole_or_cut_and_a_plain_one_is_not() {
    let key = " made-up-grebe-é-51 ";
    for (text, masked) in [
        ("key made-up-grebe-é-51 refused", "key *** refused"),
        ("key made-up-grebe-é", "key ***"),
        ("key made-up-grebe-é... refused", "key ***... refused"),
        ("key made-up-grebe-", "key made-up-grebe-"),
    ] {
        assert_eq!(mask_with(text, key), masked);
    }
    assert_eq!(
        mask_with("a made-up-16-chars b", "made-up-16-chars-51"),
        "a *** b"
    );
    assert_eq!(mask_with("a made-up-9 b", "made-up-9"), "a *** b");
    assert_eq!(
        mask_with("keys start with sk-proj-", "sk-proj-madeup5150"),
        "keys start with sk-proj-"
    );
    assert_eq!(mask_with("a dummy-key b", "dummy-key"), "a dummy-key b");
    assert_eq!(mask_with("a k b", "k"), "a k b");

    register("tern.api_key", "made-up-registered-tern-12");
    assert_eq!(mask_with("a made-up-registered-tern-12 b", ""), "a *** b");
}

#[test]
fn a_sent_key_is_masked_where_a_reply_escapes_it() {
    let key = "made-up-plovers-long/51+50/tail-4242=";
    for (text, masked) in [
        (
            r"key made-up-plovers-long\/51+50\/tail-4242= here",
            "key *** here",
        ),
        (
            "key=made-up-plovers-long%2F51%2B50%2Ftail-4242%3D&a=b",
            "key=***&a=b",
        ),
        (
            "key made-up-plovers-long/51+50/tail-4242= here",
            "key *** here",
        ),
        (r"key made-up-plovers-long\/51", "key ***"),
    ] {
        assert_eq!(mask_with(text, key), masked);
    }
}

#[test]
fn mask_with_merges_overlapping_spans_and_matches_percent_escape_hex_case() {
    let key = "sk-a/b-long-secret-123456=";
    for text in [
        "bad sk-a%2Fb-long-secret-123456%3D",
        "bad sk-a%2fb-long-secret-123456%3d",
        "bad sk-a%2fb-long-secret-123456%3D",
    ] {
        assert_eq!(mask_with(text, key), "bad ***", "{text}");
    }
    assert_eq!(
        mask_with("bad sk-a%2fB-long-secret-123456=", key),
        "bad sk-a%2fB-long-secret-123456="
    );
    assert_eq!(
        mask_with("bad made-up-pct%2F-key-51", "made-up-pct%2f-key-51"),
        "bad made-up-pct%2F-key-51"
    );
    assert_eq!(
        mask_with("made-up-grebe-è-51", "made-up-grebe-é-51"),
        "made-up-grebe-è-51"
    );
    assert_eq!(mask_with("made-up-9", "made-up-9"), "***");

    register("prefix.api_key", "made-up-prefix-99");
    assert_eq!(
        mask_with(
            "key made-up-prefix-99-tail-42 refused",
            "made-up-prefix-99-tail-42"
        ),
        "key *** refused"
    );
    register("outer.api_key", "outer-made-up-inner-88-end");
    assert_eq!(
        mask_with("key outer-made-up-inner-88-end refused", "made-up-inner-88"),
        "key *** refused"
    );
    assert_eq!(
        mask_with("made-up-prefix-99made-up-other-77", "made-up-other-77"),
        "******"
    );
    assert_eq!(
        mask_with(
            "a made-up-prefix-99 b made-up-other-77 c",
            "made-up-other-77"
        ),
        "a *** b *** c"
    );
}

#[test]
fn credential_names_are_recognised_and_locations_are_not() {
    for name in [
        "OPENAI_API_KEY",
        "TELEGRAM_BOT_TOKEN",
        "SLACK_SIGNING_SECRET",
        "EMAIL_PASSWORD",
        "OPENAI_APIKEY",
        "api_key",
        "client-secret",
        "db.passphrase",
        "AWS_CREDENTIALS",
        "GITHUB_PAT",
    ] {
        assert!(
            is_secret_name(name),
            "{name} was not taken for a credential"
        );
    }
    for name in [
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "GOOGLE_APPLICATION_CREDENTIALS_FILE",
        "api_key_env",
        "MODAL_TOKEN_ID",
        "TOKENIZERS_PARALLELISM",
        "SSH_AUTH_SOCK",
        "HERMES_HOME",
        "",
    ] {
        assert!(!is_secret_name(name), "{name} was taken for a credential");
    }
}

#[test]
fn identifier_names_shaped_like_credentials_are_not_secrets() {
    for name in [
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_KEY_12",
        "HERMES_SESSION_KEY",
        "HERMES_DASHBOARD_OIDC_TOKEN_ENDPOINT",
    ] {
        assert!(!is_secret_name(name), "{name} was taken for a credential");
    }
    assert!(is_secret_name("AWS_SESSION_TOKEN"));
}

#[test]
fn other_common_credential_names_are_recognised() {
    for name in [
        "PGPASSWORD",
        "MYSQL_PWD",
        "SMTP_PASS",
        "DB_PASS",
        "NPM_AUTH",
        "Authorization",
        "Cookie",
        "Proxy-Authorization",
    ] {
        assert!(
            is_secret_name(name),
            "{name} was not taken for a credential"
        );
    }
    for name in [
        "PGPASSWORD_FILE",
        "PWD",
        "OLDPWD",
        "PASS_THROUGH_ENV",
        "HERMES_AUTH_DEFAULT_PROVIDER",
        "HERMES_DASHBOARD_COOKIE_SECURE",
    ] {
        assert!(!is_secret_name(name), "{name} was taken for a credential");
    }
}

#[test]
fn documented_placeholder_keys_are_not_secrets() {
    for value in [
        "not-needed",
        "lm-studio",
        "LM-Studio",
        "no-key-required",
        "sk-no-key-required",
        "dummy-key",
    ] {
        assert!(
            !is_secret_value(value, false),
            "{value} was taken for a secret"
        );
    }
}

#[test]
fn settings_about_a_credential_are_not_secrets() {
    for name in [
        "OPENVIKING_API_KEY_TYPE",
        "HERMES_CHRONOS_TOKEN_LEEWAY_SECONDS",
        "HERMES_ALLOW_SECRET_STDOUT",
        "agent_key_expires_at",
        "agent_key_obtained_at",
        "agent_key_expires_in",
    ] {
        assert!(!is_secret_name(name), "{name} was taken for a credential");
    }
}

#[test]
fn a_scheme_is_stripped_only_from_an_authorization_value_with_a_real_credential() {
    // Made up.
    register("config.mcp.headers.Authorization", "Bearer not-needed");
    register("config.proxy.Authorization", "basic abc");
    register("config.db.password", "Basic ordinary-settings-2");
    register("config.api.Authorization", "bEaReR made-up-mixed-case-71");

    assert_eq!(find("Bearer not-needed"), None);
    assert_eq!(find("basic abc"), None);
    assert_eq!(find("ordinary-settings-2"), None);
    assert_eq!(
        find("Basic ordinary-settings-2").as_deref(),
        Some("config.db.password")
    );
    assert_eq!(
        find("made-up-mixed-case-71").as_deref(),
        Some("config.api.Authorization")
    );
}

#[test]
fn the_token_in_an_authorization_value_is_found_without_its_scheme() {
    // Made up, and joined at run time so secret scanners do not take the
    // literal for a real header.
    let header = ["Bearer", "made-up-bearer-ochre-58"].join(" ");
    register_json(
        "config",
        &json!({"mcp": {"headers": {"Authorization": header}}}),
    );

    assert_eq!(
        find("token=made-up-bearer-ochre-58").as_deref(),
        Some("config.mcp.headers.Authorization")
    );
    assert_eq!(mask(&header), "***");
}

#[test]
fn a_number_under_a_credential_key_is_registered_and_found() {
    // Made up.
    register_json(
        "config",
        &json!({"vault": {"pin_password": 27_182_818_284_u64}}),
    );

    assert_eq!(
        find_in_json(&json!({"body": 27_182_818_284_u64})).as_deref(),
        Some("config.vault.pin_password")
    );
    assert_eq!(mask("pin 27182818284"), "pin ***");
}

#[test]
fn short_plain_path_and_reference_values_are_not_secrets() {
    for value in [
        "hunter2",
        "required",
        "disabled",
        "/etc/key.pem",
        "~/.ssh/id",
        "C:\\keys\\a",
        "${OPENAI_API_KEY}",
    ] {
        assert!(
            !is_secret_value(value, false),
            "{value} was taken for a secret"
        );
    }
    for value in [
        "hunter2!x",
        "correcthorsebatterystaple",
        "made-up-0123456789",
    ] {
        assert!(
            is_secret_value(value, false),
            "{value} was not taken for a secret"
        );
    }
    // A credential file holds no paths, so only the path rule lifts.
    for value in ["/etc/key.pem", "~/.ssh/id", "C:\\keys\\a"] {
        assert!(
            is_secret_value(value, true),
            "{value} was not taken for a secret"
        );
    }
    for value in ["hunter2", "${OPENAI_API_KEY}", "not-needed"] {
        assert!(
            !is_secret_value(value, true),
            "{value} was taken for a secret"
        );
    }
}

#[test]
fn registered_config_values_are_found_and_masked() {
    // Made up.
    let config = json!({
        "llm_providers": {"custom": {"api_key": "made-up-registered-heron-77", "api_key_env": "SOME_VAR_NAME_LONG"}},
        "platforms": [{"token": "short"}],
    });
    register_json("config", &config);

    assert_eq!(
        find("send made-up-registered-heron-77 out").as_deref(),
        Some("config.llm_providers.custom.api_key")
    );
    assert_eq!(find("SOME_VAR_NAME_LONG"), None);
    assert_eq!(
        find_in_json(&json!({"args": ["x", {"made-up-registered-heron-77": 1}]})).as_deref(),
        Some("config.llm_providers.custom.api_key")
    );
    assert_eq!(mask("a made-up-registered-heron-77 b"), "a *** b");
    assert!(matches!(mask("nothing here"), Cow::Borrowed(_)));
}

#[test]
fn a_value_holding_another_is_masked_whole() {
    register("outer", "made-up-outer-made-up-inner-1");
    register("inner", "made-up-inner-1");

    assert_eq!(mask("x made-up-outer-made-up-inner-1 y"), "x *** y");
    assert_eq!(mask("x made-up-inner-1 y"), "x *** y");
}

#[test]
fn mask_secret_and_preview_handle_empty_short_long_and_multibyte() {
    assert_eq!(mask_secret(""), "(empty)");
    assert_eq!(mask_secret("short-secret"), "********");
    assert_eq!(mask_secret("ééééééééééééééééééé"), "********");
    // Built at run time so the release secret scan does not flag the fixture.
    let key = format!("{}-1234567890abcdefwxyz", "sk");
    assert_eq!(mask_secret(&key), "sk-1***wxyz");
    assert_eq!(mask_secret("αβγδεζηθικλμνξοπρστυ"), "αβ***τυ");

    assert_eq!(mask_secret_preview("", false, 5, "***"), "(empty)");
    assert_eq!(mask_secret_preview("abcd", false, 5, "***"), "***");
    assert_eq!(mask_secret_preview("abcde", false, 5, "***"), "***bcde");
    assert_eq!(mask_secret_preview("αβγδεζ", false, 5, "***"), "***εζ");
}

#[cfg(unix)]
#[test]
fn known_skips_non_utf8_environment_entries() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    const CHILD_FLAG: &str = "HERMES_SECRET_VALUES_NON_UTF8_CHILD";
    if std::env::var_os(CHILD_FLAG).is_none() {
        let qualified = concat!(module_path!(), "::known_skips_non_utf8_environment_entries");
        let (_, test_name) = qualified.split_once("::").unwrap();
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", test_name, "--nocapture"])
            .env(CHILD_FLAG, "1")
            .env(
                "HERMES_BAD_UTF8_TOKEN",
                OsString::from_vec(vec![0xff, 0xfe]),
            );
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env(
                "LLVM_PROFILE_FILE",
                std::env::current_dir().unwrap().join(profile),
            );
        }
        let output =
            crate::git::output_within_timeout(&mut cmd, std::time::Duration::from_secs(15))
                .expect("child test timed out");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let passed = output.status.success() && stdout.contains("1 passed");
        assert!(passed, "child test {test_name} failed:\n{stdout}");
        return;
    }
    assert!(!known()
        .iter()
        .any(|(name, _)| name == "HERMES_BAD_UTF8_TOKEN"));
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
fn win_env_block_handles_null_empty_and_live_environment() {
    // SAFETY: null pointer is explicitly handled without dereferencing or freeing.
    let null_block = unsafe { win_env::EnvBlock::from_raw(std::ptr::null_mut(), true) };
    assert!(null_block.as_slice().is_empty());

    let mut empty = [0u16, 0u16];
    // SAFETY: `empty` is a valid double-NUL-terminated stack slice and `owned` is false.
    let empty_block = unsafe { win_env::EnvBlock::from_raw(empty.as_mut_ptr(), false) };
    assert!(empty_block.as_slice().is_empty());

    let live = win_env::EnvBlock::read();
    assert!(!live.as_slice().is_empty());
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

#[test]
fn overlapping_secrets_preserve_longest_match_precedence_and_star_secrets() {
    let env_entries = vec![
        ("long_mid".to_string(), "34567890abcd".to_string()),
        ("short_left".to_string(), "1234567890".to_string()),
        ("tail_chain".to_string(), "abcdef12345".to_string()),
        (
            "outer".to_string(),
            "made-up-outer-made-up-inner-1".to_string(),
        ),
        ("inner".to_string(), "made-up-inner-1".to_string()),
        (
            "pref_long".to_string(),
            "made-up-pref-99-tail-42".to_string(),
        ),
        ("pref_short".to_string(), "made-up-pref-99".to_string()),
        ("tie_a".to_string(), "aaaa123456".to_string()),
        ("tie_b".to_string(), "123456bbbb".to_string()),
        ("low_overlap".to_string(), "90abcdef".to_string()),
        ("high_after".to_string(), "cdef12345678".to_string()),
        ("utf8_left".to_string(), "éé12345678".to_string()),
        ("utf8_right".to_string(), "12345678éééé".to_string()),
    ];
    let compiled = CompiledSecrets::build(&env_entries, &[], DEFAULT_MATCHER_SIZE_LIMIT);

    let texts = [
        "clean text without any secrets",
        "x 1234567890abcd y",
        "x 1234567890abcdef12345 y",
        "x 1234567890ab cdef12345678 y",
        "x 1234567890abcdef12345678 y",
        "x made-up-outer-made-up-inner-1 y made-up-inner-1 z",
        "x made-up-pref-99-tail-42 y made-up-pref-99 z",
        "x aaaa123456bbbb y",
        "x éé12345678éééé y",
        "short 1234567890 then longer made-up-outer-made-up-inner-1",
        "only shortest 90abcdef here",
        "only longest made-up-outer-made-up-inner-1 here",
    ];
    for text in texts {
        assert_eq!(
            compiled.mask(text),
            mask_sequential(&compiled.entries, text),
            "mask parity mismatch for {text:?}"
        );
        assert_eq!(
            compiled.find(text),
            find_sequential(&compiled.entries, text),
            "find parity mismatch for {text:?}"
        );
    }

    // Single-entry self-overlap path.
    let single = CompiledSecrets::build(
        &[("rep".to_string(), "aaaaaaaa".to_string())],
        &[],
        DEFAULT_MATCHER_SIZE_LIMIT,
    );
    assert_eq!(single.mask("aaaaaaaaaaaaaaaa"), "******");
    assert!(matches!(single.mask("aaaaaaa"), Cow::Borrowed(_)));
    assert_eq!(single.find("aaaaaaa"), None);

    // Empty matcher path.
    let empty = CompiledSecrets::build(&[], &[], DEFAULT_MATCHER_SIZE_LIMIT);
    assert!(matches!(
        empty.mask("plain ordinary text"),
        Cow::Borrowed(_)
    ));
    assert_eq!(empty.find("plain ordinary text"), None);
    let mut empty_spans = Vec::new();
    empty.collect_known_spans("plain ordinary text", &mut empty_spans);
    assert!(empty_spans.is_empty());

    // Secrets containing '*' take the sequential path on dirty input and stay zero-alloc on clean input.
    let star_entries = vec![
        ("star_secret".to_string(), "abc***def".to_string()),
        ("inner_tok".to_string(), "12345678901234".to_string()),
    ];
    let star_compiled = CompiledSecrets::build(&star_entries, &[], DEFAULT_MATCHER_SIZE_LIMIT);
    assert!(matches!(
        star_compiled.mask("completely clean input"),
        Cow::Borrowed(_)
    ));
    assert_eq!(
        star_compiled.mask("abc12345678901234def"),
        mask_sequential(&star_compiled.entries, "abc12345678901234def")
    );
}

#[test]
fn fallback_matcher_matches_regex_matcher_on_all_operations() {
    let entries = vec![
        ("k1".to_string(), "made-up-fallback-alpha-111".to_string()),
        ("k2".to_string(), "made-up-fallback-beta-222".to_string()),
    ];
    let fallback = CompiledSecrets::build(&entries, &[], 1);
    assert!(matches!(fallback.matcher, SecretMatcher::Fallback));

    assert_eq!(fallback.find("nothing matching here"), None);
    assert_eq!(
        fallback
            .find("hit made-up-fallback-beta-222 here")
            .as_deref(),
        Some("k2")
    );
    assert!(matches!(
        fallback.mask("nothing matching here"),
        Cow::Borrowed(_)
    ));
    assert_eq!(
        fallback.mask("a made-up-fallback-alpha-111 b made-up-fallback-beta-222 c"),
        "a *** b *** c"
    );

    let mut spans = Vec::new();
    fallback.collect_known_spans("x made-up-fallback-alpha-111 y", &mut spans);
    assert_eq!(spans, vec![(2, 28)]);
}

#[test]
fn payload_sizes_url_json_multiline_metachars_and_utf8_boundaries() {
    let mut entries = Vec::with_capacity(50);
    for i in 0..48 {
        entries.push((
            format!("PROVIDER_{i}_API_KEY"),
            format!("made-up-scale-token-{i:02}-xyz987654"),
        ));
    }
    entries.push((
        "META_REGEX_KEY".to_string(),
        "a.b+c?d(e)[f]{g}^h$i|j\\k".to_string(),
    ));
    entries.push((
        "UTF8_TOKEN".to_string(),
        "made-up-日本語-🦀-token-99".to_string(),
    ));

    let compiled_15 = CompiledSecrets::build(&entries[..15], &[], DEFAULT_MATCHER_SIZE_LIMIT);
    let compiled_50 = CompiledSecrets::build(&entries, &[], DEFAULT_MATCHER_SIZE_LIMIT);

    // Short / empty fast paths.
    assert!(matches!(mask(""), Cow::Borrowed(_)));
    assert!(matches!(mask("1234567"), Cow::Borrowed(_)));
    assert_eq!(find(""), None);
    assert_eq!(find("1234567"), None);
    assert_eq!(mask_with("short", "made-up-long-key-123"), "short");

    // 1 KiB, 64 KiB, 1 MiB, 4 MiB clean and dirty payloads across 15 and 50 secrets.
    let base_line = "2026-12-31T10:15:30Z INFO worker step=42 status=ok module=secret_values\n";
    for size in [1024usize, 64 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
        let mut clean = String::with_capacity(size + base_line.len());
        while clean.len() < size {
            clean.push_str(base_line);
        }
        clean.truncate(size);

        assert!(matches!(compiled_15.mask(&clean), Cow::Borrowed(_)));
        assert!(matches!(compiled_50.mask(&clean), Cow::Borrowed(_)));
        assert_eq!(compiled_50.find(&clean), None);

        let mut dirty = clean;
        dirty.push_str("\nhttps://api.example.test/v1?k=");
        dirty.push_str(&entries[0].1);
        dirty.push_str("\n{\"meta\":\"");
        dirty.push_str(&entries[48].1);
        dirty.push_str("\",\"utf8\":\"🦀");
        dirty.push_str(&entries[49].1);
        dirty.push_str("🦀\"}");

        let masked = compiled_50.mask(&dirty);
        assert!(!masked.contains(&entries[0].1));
        assert!(!masked.contains(&entries[48].1));
        assert!(!masked.contains(&entries[49].1));
        assert!(masked.contains("https://api.example.test/v1?k=***"));
        assert!(masked.contains("\"meta\":\"***\""));
        assert!(masked.contains("\"utf8\":\"🦀***🦀\""));
    }
}

#[test]
fn find_in_json_handles_primitives_numbers_keys_and_deep_nesting() {
    assert_eq!(find_in_json(&Value::Null), None);
    assert_eq!(find_in_json(&json!(true)), None);
    assert_eq!(find_in_json(&json!("")), None);
    assert_eq!(find_in_json(&json!("1234567")), None);
    assert_eq!(find_in_json(&json!(0)), None);
    assert_eq!(find_in_json(&json!(9_999_999)), None);
    assert_eq!(find_in_json(&json!(-999_999)), None);
    assert_eq!(find_in_json(&json!([])), None);
    assert_eq!(find_in_json(&json!({})), None);

    // Register a negative-number secret and a float-shaped secret to verify exact length boundaries.
    register("neg.pin_secret", "-1000000");
    register("float.pin_secret", "12345.6789");
    assert_eq!(
        find_in_json(&json!(-1_000_000)).as_deref(),
        Some("neg.pin_secret")
    );
    assert_eq!(
        find_in_json(&json!(12345.6789)).as_deref(),
        Some("float.pin_secret")
    );
    assert_eq!(
        find_in_json(&json!({"a": null, "b": false, "c": 42, "d": -5})),
        None
    );

    // Deeply nested JSON (32 levels deep) clean and dirty.
    register("deep.leaf_api_key", "made-up-deep-json-leaf-secret-999");
    let mut clean_deep = json!({"leaf": "ordinary-clean-string", "count": 123, "flag": true});
    let mut dirty_deep = json!({"leaf": "leak made-up-deep-json-leaf-secret-999 here"});
    for depth in 0..32 {
        clean_deep = json!({
            "depth": depth,
            "items": [depth, "clean-sibling"],
            "child": clean_deep,
        });
        dirty_deep = json!({
            "depth": depth,
            "items": [depth, "clean-sibling"],
            "child": dirty_deep,
        });
    }
    assert_eq!(find_in_json(&clean_deep), None);
    assert_eq!(
        find_in_json(&dirty_deep).as_deref(),
        Some("deep.leaf_api_key")
    );

    // Verify empty-entries branch in `find_in_json_with` via isolated CompiledSecrets.
    let empty = CompiledSecrets::empty();
    assert_eq!(
        find_in_json_with(&empty, &json!({"k": "long-enough-value"})),
        None
    );
}
