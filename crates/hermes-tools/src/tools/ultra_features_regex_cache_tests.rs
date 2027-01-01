// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::*;

fn make_rule(id: &str, pattern: &str, effect: &str) -> StreamRule {
    StreamRule {
        id: id.into(),
        pattern: pattern.into(),
        effect: effect.into(),
        message: format!("msg-{id}"),
    }
}

fn symbol_tuples(path: &str, content: &str) -> Vec<(String, String, usize)> {
    extract_symbols(Path::new(path), content)
        .into_iter()
        .map(|s| (s.kind, s.name, s.line))
        .collect()
}

#[test]
fn extract_symbols_matches_all_rust_and_python_constructs() {
    let rust_src = concat!(
        "// fn ignored_comment()\n",
        "fn bare_fn() {}\r\n",
        "  pub(crate) async fn async_pub() {}\n",
        "pub struct Point { x: i32 }\n",
        "pub(super) enum Mode { Fast }\n",
        "pub trait Runner {}\n",
        "const LIMIT: usize = 4;\n",
        "let x = 1;\n",
    );
    assert_eq!(
        symbol_tuples("src/lib.rs", rust_src),
        vec![
            ("function".into(), "bare_fn".into(), 2),
            ("function".into(), "async_pub".into(), 3),
            ("struct".into(), "Point".into(), 4),
            ("enum".into(), "Mode".into(), 5),
            ("trait".into(), "Runner".into(), 6),
            ("const".into(), "LIMIT".into(), 7),
        ]
    );

    let py_src = "def parse(x):\n    pass\nclass Engine:\n    def run(self):\n        pass\n";
    assert_eq!(
        symbol_tuples("pkg/mod.py", py_src),
        vec![
            ("function".into(), "parse".into(), 1),
            ("class".into(), "Engine".into(), 3),
            ("function".into(), "run".into(), 4),
        ]
    );
}

#[test]
fn extract_symbols_matches_js_ts_go_and_skips_unknown_extensions() {
    let ts_src = concat!(
        "export function init(a: number) {}\n",
        "class Widget {}\n",
        "export interface Config { id: string }\n",
        "type Alias = string;\n",
        "export const VERSION = 1;\n",
        "const not_assigned;\n",
    );
    let expected_ts = vec![
        ("function".into(), "init".into(), 1),
        ("class".into(), "Widget".into(), 2),
        ("interface".into(), "Config".into(), 3),
        ("type".into(), "Alias".into(), 4),
        ("const".into(), "VERSION".into(), 5),
    ];
    assert_eq!(symbol_tuples("web/app.ts", ts_src), expected_ts);
    assert_eq!(symbol_tuples("web/app.jsx", ts_src), expected_ts);

    let go_src = concat!(
        "package main\n",
        "func Helper() {}\n",
        "func (s *Server) Handle(req int) {}\n",
        "type Server struct {}\n",
    );
    assert_eq!(
        symbol_tuples("cmd/main.go", go_src),
        vec![
            ("function".into(), "Helper".into(), 2),
            ("function".into(), "Handle".into(), 3),
            ("type".into(), "Server".into(), 4),
        ]
    );

    assert!(extract_symbols(Path::new("README.md"), "fn nope() {}").is_empty());
    assert!(extract_symbols(Path::new("no_extension"), "def nope(): pass").is_empty());
    assert!(extract_symbols(Path::new("empty.rs"), "").is_empty());
}

#[test]
fn extract_symbols_handles_unicode_lines_and_eight_concurrent_threads() {
    let cases = [
        (
            "a.rs",
            "// café 東京\npub fn alpha_1() {}\n// ✓\nstruct Beta;\n",
        ),
        (
            "b.py",
            "# café\ndef gamma_2(x):\n    return '東京'\nclass Delta:\n    pass\n",
        ),
        (
            "c.tsx",
            "// 日本語\nexport function eps_3() {}\nconst ZETA = 9;\n",
        ),
        ("d.go", "// naïve\nfunc (r *R) Eta_4() {}\ntype Theta int\n"),
        ("e.txt", "fn ignored() {}\n"),
    ];
    let expected: Vec<_> = cases.iter().map(|(p, src)| symbol_tuples(p, src)).collect();

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let expected = expected.clone();
            std::thread::spawn(move || {
                for _ in 0..25 {
                    for ((path, src), want) in cases.iter().zip(&expected) {
                        assert_eq!(&symbol_tuples(path, src), want, "{path}");
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("symbol extraction thread panicked");
    }
}

#[test]
fn stream_rule_cache_handles_valid_invalid_empty_unicode_and_case() {
    let cache = RwLock::new(StreamRuleRegexCache::new(16));
    let empty_eval = evaluate_stream_rules_with_cache(&cache, "anything", &[]);
    assert_eq!(empty_eval["verdict"], "allow");
    assert_eq!(empty_eval["matches"].as_array().map(Vec::len), Some(0));

    let rules = vec![
        make_rule("bad-open", "(", "abort"),
        make_rule("bad-bracket", "[unclosed", "retry"),
        make_rule("empty-pat", "", "warn"),
        make_rule("case-sensitive", "ExactCase", "warn"),
        make_rule("case-insensitive", "(?i)exactcase", "inject"),
        make_rule("unicode", "café|東京", "retry"),
        make_rule("dup-unicode", "café|東京", "warn"),
    ];

    for _ in 0..3 {
        let res = evaluate_stream_rules_with_cache(&cache, "exactcase in 東京", &rules);
        assert_eq!(res["verdict"], "retry");
        let ids: Vec<&str> = res["matches"]
            .as_array()
            .expect("matches array")
            .iter()
            .filter_map(|m| m["id"].as_str())
            .collect();
        assert_eq!(
            ids,
            vec!["empty-pat", "case-insensitive", "unicode", "dup-unicode"]
        );
    }

    let guard = cache.read_or_recover();
    assert!(matches!(guard.get("("), Some(None)));
    assert!(matches!(guard.get("[unclosed"), Some(None)));
    assert!(matches!(guard.get(""), Some(Some(_))));
    assert!(matches!(guard.get("café|東京"), Some(Some(_))));
}

#[test]
fn stream_rule_verdict_precedence_matches_all_effect_pairs() {
    let cache = RwLock::new(StreamRuleRegexCache::new(8));
    let pairs = [
        ("warn", "custom", "warn"),
        ("warn", "inject", "inject"),
        ("inject", "warn", "inject"),
        ("inject", "retry", "retry"),
        ("retry", "inject", "retry"),
        ("retry", "abort", "abort"),
        ("abort", "retry", "abort"),
    ];
    for (first, second, want) in pairs {
        let rules = [
            make_rule("r1", "hit", first),
            make_rule("r2", "hit", second),
        ];
        let out = evaluate_stream_rules_with_cache(&cache, "hit", &rules);
        assert_eq!(out["verdict"], want, "({first}, {second})");
    }
}

#[test]
fn stream_rule_cache_evicts_oldest_and_ignores_duplicate_insert() {
    let mut cache = StreamRuleRegexCache::new(3);
    cache.insert("p1".into(), Regex::new("p1").ok());
    cache.insert("p2".into(), Regex::new("p2").ok());
    cache.insert("p3".into(), None);
    assert_eq!(cache.entries.len(), 3);

    // Duplicate insert must not evict an existing entry.
    cache.insert("p1".into(), Regex::new("p1").ok());
    assert_eq!(cache.entries.len(), 3);
    assert!(cache.get("p1").is_some());
    assert!(cache.get("p2").is_some());
    assert!(cache.get("p3").is_some());

    // Inserting past cap evicts the oldest entry ("p1") first.
    cache.insert("p4".into(), Regex::new("p4").ok());
    assert_eq!(cache.entries.len(), 3);
    assert!(cache.get("p1").is_none());
    assert!(cache.get("p2").is_some());
    assert!(cache.get("p3").is_some());
    assert!(cache.get("p4").is_some());
}

#[test]
fn stream_rule_cache_bounds_growth_at_small_and_default_cap() {
    let small = RwLock::new(StreamRuleRegexCache::new(2));
    let rules = vec![
        make_rule("r1", "alpha", "warn"),
        make_rule("r2", "(", "abort"),
        make_rule("r3", "beta", "inject"),
        make_rule("r4", "gamma", "retry"),
    ];
    let out = evaluate_stream_rules_with_cache(&small, "alpha beta gamma", &rules);
    assert_eq!(out["verdict"], "retry");
    assert_eq!(out["matches"].as_array().map(Vec::len), Some(3));
    assert_eq!(small.read_or_recover().entries.len(), 2);

    let default_sized = RwLock::new(StreamRuleRegexCache::new(STREAM_RULE_REGEX_CACHE_CAP));
    let many_rules: Vec<_> = (0..(STREAM_RULE_REGEX_CACHE_CAP + 40))
        .map(|i| make_rule(&format!("r{i}"), &format!("token_{i}\\b"), "warn"))
        .collect();
    let res = evaluate_stream_rules_with_cache(&default_sized, "token_0 token_295", &many_rules);
    assert_eq!(res["verdict"], "warn");
    assert_eq!(res["matches"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        default_sized.read_or_recover().entries.len(),
        STREAM_RULE_REGEX_CACHE_CAP
    );
}

#[test]
fn stream_rule_cache_recovers_from_poisoned_rwlock() {
    let cache = Arc::new(RwLock::new(StreamRuleRegexCache::new(8)));
    let warm = [make_rule("w1", "warm", "warn")];
    assert_eq!(
        evaluate_stream_rules_with_cache(&cache, "warm", &warm)["verdict"],
        "warn"
    );

    let poisoner = Arc::clone(&cache);
    let panicked = std::thread::spawn(move || {
        let _guard = poisoner.write().expect("acquire write lock");
        panic!("simulated writer panic");
    })
    .join();
    assert!(panicked.is_err());
    assert!(cache.is_poisoned());

    let rules = [
        make_rule("w1", "warm", "warn"),
        make_rule("c2", "cold_hit", "inject"),
        make_rule("bad", "[", "abort"),
    ];
    let res = evaluate_stream_rules_with_cache(&cache, "warm cold_hit", &rules);
    assert_eq!(res["verdict"], "inject");
    assert_eq!(res["matches"].as_array().map(Vec::len), Some(2));
}

#[test]
fn stream_rule_cache_handles_eight_concurrent_threads() {
    let contended = Arc::new(RwLock::new(StreamRuleRegexCache::new(4)));
    let rules = Arc::new(vec![
        make_rule("r1", r"(?i)\bpassed\b", "warn"),
        make_rule("r2", r"café", "inject"),
        make_rule("r3", r"(", "abort"),
        make_rule("r4", r"\bneedle_4\b", "retry"),
        make_rule("r5", r"\bneedle_5\b", "warn"),
        make_rule("r6", r"", "warn"),
    ]);

    let handles: Vec<_> = (0..8)
        .map(|tid| {
            let cache = Arc::clone(&contended);
            let rules = Arc::clone(&rules);
            std::thread::spawn(move || {
                let text = if tid % 2 == 0 {
                    "PASSED at café with needle_4"
                } else {
                    "plain café note"
                };
                let want_verdict = if tid % 2 == 0 { "retry" } else { "inject" };
                let want_count = if tid % 2 == 0 { 4 } else { 2 };
                for _ in 0..40 {
                    let local = evaluate_stream_rules_with_cache(&cache, text, &rules);
                    assert_eq!(local["verdict"], want_verdict);
                    assert_eq!(local["matches"].as_array().map(Vec::len), Some(want_count));

                    let global = evaluate_stream_rules(text, &rules);
                    assert_eq!(global["verdict"], want_verdict);
                    assert_eq!(global["matches"].as_array().map(Vec::len), Some(want_count));
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("stream rule thread panicked");
    }
    assert!(contended.read_or_recover().entries.len() <= 4);
}

#[tokio::test]
async fn lsp_workspace_symbols_and_stream_rule_guard_work_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    tokio::fs::create_dir_all(&src).await.expect("create src");
    tokio::fs::write(src.join("a.rs"), "pub async fn alpha() {}\nstruct Beta;\n")
        .await
        .expect("write rust");
    tokio::fs::write(src.join("b.py"), "def gamma():\n    pass\n")
        .await
        .expect("write py");
    tokio::fs::write(src.join("c.go"), "func Delta() {}\n")
        .await
        .expect("write go");

    let lsp_out = lsp_inspect(json!({"action": "workspace_symbols", "path": src, "limit": 50}))
        .await
        .expect("workspace_symbols");
    let lsp_val: Value = serde_json::from_str(&lsp_out).expect("parse lsp json");
    assert_eq!(lsp_val["symbols"].as_array().map(Vec::len), Some(4));

    let state = UltraFeatureState::new(tmp.path().join("state"));
    let guard_out = stream_rule_guard(
        json!({"action": "evaluate", "text": "I will implement and tests passed"}),
        &state,
    )
    .await
    .expect("stream_rule_guard");
    let guard_val: Value = serde_json::from_str(&guard_out).expect("parse guard json");
    assert_eq!(guard_val["verdict"], "warn");
    assert_eq!(guard_val["matches"].as_array().map(Vec::len), Some(2));
}
