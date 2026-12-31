// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::*;
use serde_json::json;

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
