// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::*;
use serde_json::json;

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
