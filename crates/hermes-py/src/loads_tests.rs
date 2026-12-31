// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::loads;
use crate::Py;

#[test]
fn object_dedup_preserves_order_and_last_value_across_index_threshold() {
    for count in [15usize, 16, 17, 64] {
        let mut entries = Vec::with_capacity(count + 4);
        for i in 0..count {
            entries.push(format!("\"k_{i:03}\": {i}"));
        }
        // Overwrite early key (pre-threshold), boundary key, and late key (post-threshold).
        entries.push("\"k_000\": 1000".to_string());
        entries.push(format!("\"k_{:03}\": 2000", count - 1));
        entries.push("\"k_00\\u0035\": 3000".to_string());
        entries.push("\"k_000\": 4000".to_string());
        let doc = format!("{{{}}}", entries.join(", "));

        let mut expected = Vec::with_capacity(count);
        for i in 0..count {
            let value = match i {
                0 => 4000,
                5 => 3000,
                last if last == count - 1 => 2000,
                n => n as i128,
            };
            expected.push((format!("k_{i:03}"), Py::Int(value)));
        }
        assert_eq!(loads(&doc).unwrap(), Py::Dict(expected), "count={count}");
    }
}

#[test]
fn escaped_keys_above_threshold_deduplicate_against_plain_and_escaped_keys() {
    let mut entries = Vec::new();
    for i in 0..20 {
        entries.push(format!("\"plain_{i:02}\": {i}"));
    }
    entries.push("\"esc\\nkey\": 100".to_string());
    entries.push("\"esc\\u000akey\": 200".to_string());
    entries.push("\"plain_18\": 180".to_string());
    let doc = format!("{{{}}}", entries.join(","));

    let mut expected: Vec<(String, Py)> = (0..20)
        .map(|i| {
            let v = if i == 18 { 180 } else { i };
            (format!("plain_{i:02}"), Py::Int(v))
        })
        .collect();
    expected.push(("esc\nkey".to_string(), Py::Int(200)));

    assert_eq!(loads(&doc).unwrap(), Py::Dict(expected));
}

#[test]
fn string_fast_path_and_escape_path_match_unicode_and_errors() {
    assert_eq!(loads(r#""""#).unwrap(), Py::from(""));
    assert_eq!(
        loads("\"plain ascii and héllo 世界 😀\"").unwrap(),
        Py::from("plain ascii and héllo 世界 😀")
    );
    assert_eq!(loads(r#""\n""#).unwrap(), Py::from("\n"));
    assert_eq!(
        loads(r#""prefix\tmiddle\u00e9\ud83d\ude00suffix""#).unwrap(),
        Py::from("prefix\tmiddle\u{e9}\u{1f600}suffix")
    );

    let err_cases = [
        ("\"", "Unterminated string starting at: char 1"),
        ("\"abc", "Unterminated string starting at: char 4"),
        ("\"é", "Unterminated string starting at: char 2"),
        ("\"a\\n", "Unterminated string starting at: char 4"),
        ("\"\x01\"", "Invalid control character at: char 2"),
        ("\"a\nb\"", "Invalid control character at: char 3"),
        ("\"é\x01b\"", "Invalid control character at: char 3"),
        ("\"a\\n\tb\"", "Invalid control character at: char 5"),
    ];
    for (input, expected) in err_cases {
        assert_eq!(loads(input).unwrap_err(), expected, "input={input:?}");
    }
}
