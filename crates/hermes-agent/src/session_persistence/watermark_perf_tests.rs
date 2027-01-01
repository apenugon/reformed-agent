// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Regression tests for prefix-watermark incremental session flushing,
//! external-writer invalidation, LRU eviction, and lifecycle invalidation.

use super::*;
use hermes_core::{FunctionCall, Message, ToolCall};
use rusqlite::Connection;
use serde_json::json;

fn rich_message_with_all_json_variants() -> Message {
    let mut msg = Message::assistant_with_tool_calls(
        Some("Assistant payload long enough to exercise 32-byte chunk hashing!".into()),
        vec![ToolCall {
            id: "call_json_variants_0123456789".into(),
            function: FunctionCall {
                name: "inspect".into(),
                arguments: r#"{"path":"crates/hermes-agent/src/session_persistence.rs"}"#.into(),
            },
            extra_content: Some(json!({
                "null_field": null,
                "bool_true": true,
                "bool_false": false,
                "int_num": 42,
                "float_num": 3.5,
                "short_str": "abc",
                "med_str": "0123456789abcdef",
                "arr": [1, "two", null, [true, false]],
                "obj": {"nested": "value"}
            })),
        }],
    );
    msg.reasoning_content = Some("0123456789abcdef0123456789abcdef_tail".into());
    msg
}

#[test]
fn watermark_fast_path_skips_historical_row_reads_and_detects_all_mutations() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());

    let mut history = vec![
        Message::system("system prompt"),
        Message::user("short"),
        Message::user(""),
        Message::assistant_with_tool_calls(
            None,
            vec![ToolCall {
                id: "call_no_extra".into(),
                function: FunctionCall {
                    name: "ping".into(),
                    arguments: "{}".into(),
                },
                extra_content: None,
            }],
        ),
        rich_message_with_all_json_variants(),
        Message::tool_result_with_name("call_json_variants_0123456789", "inspect", "ok"),
    ];
    store
        .persist_session("wm", &history, Some("gpt-5"), Some("desktop"), None, None)
        .unwrap();

    // Attach an authorizer to the pooled connection that counts reads of
    // `messages.reasoning_content`. Neither the watermark `(COUNT(*), MAX(id))` query
    // nor the FTS `messages_ai`/`messages_ad` triggers read `reasoning_content`, so
    // any read here proves `active_message_prefix` ran.
    let prefix_reads = Arc::new(AtomicUsize::new(0));
    let reads_ref = Arc::clone(&prefix_reads);
    {
        let mut guard = store.lock_pool();
        let pooled = guard.as_mut().expect("pool initialized");
        pooled
            .conn
            .authorizer(Some(move |ctx: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name: "messages",
                    column_name: "reasoning_content",
                } = ctx.action
                {
                    reads_ref.fetch_add(1, Ordering::SeqCst);
                }
                Authorization::Allow
            }))
            .unwrap();
    }

    // Exact match: zero prefix reads, zero rows rewritten.
    store
        .persist_session("wm", &history, Some("gpt-5"), Some("desktop"), None, None)
        .unwrap();
    assert_eq!(prefix_reads.load(Ordering::SeqCst), 0);

    // Pure append: zero prefix reads!
    for turn in 0..10 {
        history.push(Message::user(format!("Turn {turn} prompt")));
        history.push(Message::assistant(format!(
            "Turn {turn} response with enough bytes to hit the 32-byte chunk path easily"
        )));
        store
            .persist_session("wm", &history, Some("gpt-5"), Some("desktop"), None, None)
            .unwrap();
    }
    assert_eq!(
        prefix_reads.load(Ordering::SeqCst),
        0,
        "watermark fast path must not re-read historical message rows"
    );
    assert_eq!(store.load_session("wm").unwrap(), history);

    // Mutate a single character inside an existing message -> fingerprint mismatch triggers fallback.
    history[1].content = Some("shorX".into());
    store
        .persist_session("wm", &history, Some("gpt-5"), Some("desktop"), None, None)
        .unwrap();
    assert!(
        prefix_reads.load(Ordering::SeqCst) > 0,
        "middle edit must fall back to full prefix verification"
    );
    assert_eq!(store.load_session("wm").unwrap(), history);

    // Subsequent append after fallback must hit the refreshed watermark again.
    prefix_reads.store(0, Ordering::SeqCst);
    history.push(Message::user("post-fallback append"));
    store
        .persist_session("wm", &history, Some("gpt-5"), Some("desktop"), None, None)
        .unwrap();
    assert_eq!(prefix_reads.load(Ordering::SeqCst), 0);
    assert_eq!(store.load_session("wm").unwrap(), history);

    // Truncation must also fall back and refresh the watermark cleanly.
    history.truncate(3);
    store
        .persist_session("wm", &history, Some("gpt-5"), Some("desktop"), None, None)
        .unwrap();
    assert!(prefix_reads.load(Ordering::SeqCst) > 0);
    assert_eq!(store.load_session("wm").unwrap(), history);

    // Appending after truncation hits the fast path again.
    prefix_reads.store(0, Ordering::SeqCst);
    history.push(Message::assistant("after truncate"));
    store
        .persist_session("wm", &history, Some("gpt-5"), Some("desktop"), None, None)
        .unwrap();
    assert_eq!(prefix_reads.load(Ordering::SeqCst), 0);
    assert_eq!(store.load_session("wm").unwrap(), history);

    // Clear authorizer before dropping.
    {
        let mut guard = store.lock_pool();
        if let Some(pooled) = guard.as_mut() {
            let _ = pooled
                .conn
                .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        }
    }
}

#[test]
fn cross_process_external_writer_invalidates_watermark_without_data_loss_or_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let writer_a = SessionPersistence::new(tmp.path());
    let writer_b = SessionPersistence::new(tmp.path());

    let mut history = vec![Message::user("turn 1"), Message::assistant("reply 1")];
    writer_a
        .persist_session("shared", &history, None, None, None, None)
        .unwrap();

    // Case 1: External instance appends a message to the same session.
    let mut external_history = history.clone();
    external_history.push(Message::user("external turn"));
    writer_b
        .persist_session("shared", &external_history, None, None, None, None)
        .unwrap();

    // writer_a persists its own next turn; data_version mismatch must force full prefix sync,
    // replacing the diverged external row without leaving duplicates or losing messages.
    history.push(Message::user("turn 2 from a"));
    writer_a
        .persist_session("shared", &history, None, None, None, None)
        .unwrap();
    assert_eq!(writer_a.load_session("shared").unwrap(), history);
    assert_eq!(writer_b.load_session("shared").unwrap(), history);

    // Case 2: External raw SQLite UPDATE changes content in-place (same COUNT(*) and MAX(id)!).
    let raw = Connection::open(writer_a.db_path()).unwrap();
    raw.execute(
        "UPDATE messages SET content = 'tampered-externally' WHERE session_id = 'shared' AND content = 'reply 1'",
        [],
    )
    .unwrap();
    drop(raw);

    history.push(Message::assistant("reply 2 from a"));
    writer_a
        .persist_session("shared", &history, None, None, None, None)
        .unwrap();
    assert_eq!(writer_a.load_session("shared").unwrap(), history);

    // Case 3: Direct stale watermark with matching prefix but wrong DB count/max_id
    // exercises the in-transaction `(COUNT(*), MAX(id))` defense-in-depth fallback.
    let conn = Connection::open(writer_a.db_path()).unwrap();
    let stale_wm = PrefixWatermark::from_messages(&history[..2], 999_999, MAX_WATERMARK_BYTES)
        .expect("small prefix fits budget");
    let refreshed = SessionPersistence::flush_messages_to_session_db_cached(
        &conn,
        "shared",
        &history,
        Some(&stale_wm),
    )
    .unwrap();
    match refreshed {
        WatermarkUpdate::Replace(Some(wm)) => assert_eq!(wm.messages.len(), history.len()),
        other => panic!("expected Replace watermark fallback, got {other:?}"),
    }
    assert_eq!(writer_a.load_session("shared").unwrap(), history);
}

#[test]
fn watermark_cache_is_bounded_and_respects_lru_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());

    for idx in 0..(MAX_WATERMARK_SESSIONS + 12) {
        let sid = format!("sess-{idx:03}");
        store
            .persist_session(
                &sid,
                &[Message::user(format!("msg {idx}"))],
                None,
                None,
                None,
                None,
            )
            .unwrap();
    }

    let cached_len = store
        .lock_pool()
        .as_ref()
        .expect("pool populated")
        .watermarks
        .len();
    assert_eq!(cached_len, MAX_WATERMARK_SESSIONS);

    // Evicted session still persists and loads accurately via fallback.
    let msgs = vec![Message::user("msg 0"), Message::assistant("follow up")];
    store
        .persist_session("sess-000", &msgs, None, None, None, None)
        .unwrap();
    assert_eq!(store.load_session("sess-000").unwrap(), msgs);
}

#[test]
fn lifecycle_mutations_invalidate_cached_watermarks_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());

    // Rewind + restore invalidation.
    let turns = vec![
        Message::user("turn 1"),
        Message::assistant("reply 1"),
        Message::user("turn 2"),
        Message::assistant("reply 2"),
    ];
    store
        .persist_session("life", &turns, Some("gpt-5"), Some("cli"), None, None)
        .unwrap();
    let rewound = store.rewind_active_user_turns("life", 1).unwrap().unwrap();
    assert_eq!(store.load_session("life").unwrap().len(), 2);

    // Persisting a replacement branch after rewind must not use the pre-rewind watermark.
    let branch = vec![
        Message::user("turn 1"),
        Message::assistant("reply 1"),
        Message::user("replacement turn 2"),
    ];
    store
        .persist_session("life", &branch, Some("gpt-5"), Some("cli"), None, None)
        .unwrap();
    assert_eq!(store.load_session("life").unwrap(), branch);

    // Restoring rewound rows invalidates the watermark so the next persist reconciles cleanly.
    assert_eq!(
        store
            .restore_rewound_since("life", rewound.target_message_id)
            .unwrap(),
        2
    );
    store
        .persist_session("life", &branch, Some("gpt-5"), Some("cli"), None, None)
        .unwrap();
    assert_eq!(store.load_session("life").unwrap(), branch);

    // Delete + re-create same session id must not reuse pre-delete watermark.
    assert!(store.delete_session("life").unwrap());
    let recreated = vec![Message::user("fresh session")];
    store
        .persist_session("life", &recreated, Some("gpt-5"), Some("cli"), None, None)
        .unwrap();
    assert_eq!(store.load_session("life").unwrap(), recreated);

    // Empty delete + vacuum + import all clear/invalidate watermarks cleanly.
    store
        .persist_session("empty-life", &[], None, None, None, None)
        .unwrap();
    assert!(store.delete_session_if_empty("empty-life").unwrap());
    store.vacuum().unwrap();
    let imported = [(
        Message::user("imported turn"),
        "2026-01-01T00:00:00Z".to_string(),
    )];
    store
        .import_sessions(|imp| {
            imp.add_session(&ImportedSession {
                id: "imp-1",
                model: Some("gpt-5"),
                platform: Some("cli"),
                title: None,
                system_prompt: None,
                model_config: None,
                parent_session_id: None,
                created_at: "2026-01-01T00:00:00Z",
                updated_at: "2026-01-01T00:00:00Z",
                ended_at: None,
                end_reason: None,
                messages: &imported,
            })
        })
        .unwrap();
    assert_eq!(store.load_session("imp-1").unwrap().len(), 1);
}

#[test]
fn exact_prefix_watermark_detects_field_changes_and_enforces_byte_budget() {
    let base = rich_message_with_all_json_variants();
    let cached = PersistedMessage::from_message(&base);
    assert!(cached.matches(&base));

    let mut left = Message::user("ab");
    left.name = Some("c".into());
    let mut right = Message::user("a");
    right.name = Some("bc".into());
    assert!(!PersistedMessage::from_message(&left).matches(&right));

    let mut diff_role = base.clone();
    diff_role.role = MessageRole::User;
    let mut diff_reasoning = base.clone();
    diff_reasoning.reasoning_content = Some("changed".into());
    let mut diff_extra = base.clone();
    diff_extra.tool_calls.as_mut().unwrap()[0].extra_content = Some(json!({"int_num": 43}));
    for variant in [diff_role, diff_reasoning, diff_extra] {
        assert!(!cached.matches(&variant));
    }

    // Budget cap refuses to retain oversized transcripts without failing persistence.
    assert!(PrefixWatermark::from_messages(&[base], 1, 16).is_none());
}

#[test]
fn pooled_db_auxiliary_paths_and_file_invalidation() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());
    assert!((1..=2).contains(&store.fts_index_count().unwrap()));

    store
        .persist_session(
            "rec",
            &[Message::user("hello")],
            Some("gpt-5"),
            Some("desktop"),
            None,
            None,
        )
        .unwrap();
    assert!(store
        .update_session_lineage("rec", None, Some("done"), None, None)
        .unwrap());
    store
        .recover_local_prompt(
            "rec",
            vec![Message::user("hello")],
            "recovered".into(),
            Some("gpt-5"),
        )
        .unwrap();
    assert_eq!(store.load_session("rec").unwrap().len(), 2);

    store.ensure_db().unwrap();
    std::fs::remove_file(store.db_path()).unwrap();
    assert!(!store.is_pooled_schema_current(&store.lock_pool()));

    std::fs::write(store.db_path(), b"not a sqlite database").unwrap();
    assert!(store.with_ensured_db_no_repair(|_| Ok(())).is_err());
}

#[test]
fn watermark_budget_overflow_drops_cached_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());
    store.ensure_db().unwrap();
    {
        let mut guard = store.lock_pool();
        let pooled = guard.as_mut().expect("pool initialized");
        let huge = PrefixWatermark {
            messages: vec![PersistedMessage::from_message(&Message::user("x"))],
            approx_bytes: MAX_WATERMARK_BYTES + 1,
            max_id: 1,
            last_used: 0,
        };
        pooled.replace_watermark("huge-replace".into(), huge);
        assert!(!pooled.watermarks.contains_key("huge-replace"));

        let small = PrefixWatermark::from_messages(&[Message::user("a")], 1, MAX_WATERMARK_BYTES)
            .expect("fits budget");
        pooled.replace_watermark("huge-append".into(), small);
        pooled.append_watermark(
            "huge-append".into(),
            vec![PersistedMessage::from_message(&Message::user("b"))],
            MAX_WATERMARK_BYTES + 1,
            2,
        );
        assert!(!pooled.watermarks.contains_key("huge-append"));
    }

    let seed = [Message::user("seed")];
    store
        .persist_session("big-flush", &seed, Some("gpt-5"), Some("cli"), None, None)
        .unwrap();
    store
        .lock_pool()
        .as_mut()
        .unwrap()
        .watermarks
        .get_mut("big-flush")
        .unwrap()
        .approx_bytes = MAX_WATERMARK_BYTES;
    let grown = [Message::user("seed"), Message::assistant("overflow")];
    store
        .persist_session("big-flush", &grown, Some("gpt-5"), Some("cli"), None, None)
        .unwrap();
    assert!(store
        .lock_pool()
        .as_ref()
        .is_some_and(|p| !p.watermarks.contains_key("big-flush")));
}

#[test]
fn upsert_session_error_propagates_and_evicts_pool() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());
    store.ensure_db().unwrap();
    let conn = Connection::open(store.db_path()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER block_upsert BEFORE INSERT ON sessions
         BEGIN SELECT RAISE(ABORT, 'upsert blocked'); END;",
    )
    .unwrap();
    let err = store
        .persist_session("blocked-id", &[Message::user("hi")], None, None, None, None)
        .unwrap_err();
    assert!(err.to_string().contains("upsert blocked"));
    assert!(store.lock_pool().is_none());
    conn.execute_batch("DROP TRIGGER block_upsert").unwrap();
}

#[test]
fn evict_watermarks_to_budget_enforces_exact_byte_and_keep_boundaries() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());
    store.ensure_db().unwrap();
    let mut guard = store.lock_pool();
    let pooled = guard.as_mut().unwrap();
    let mk = |bytes: usize, last_used: u64| PrefixWatermark {
        messages: vec![PersistedMessage::from_message(&Message::user("m"))],
        approx_bytes: bytes,
        max_id: 1,
        last_used,
    };

    // Exact byte limit with 2 entries must not evict.
    pooled
        .watermarks
        .insert("a".into(), mk(MAX_WATERMARK_BYTES / 2, 1));
    pooled.watermarks.insert(
        "b".into(),
        mk(MAX_WATERMARK_BYTES - MAX_WATERMARK_BYTES / 2, 2),
    );
    pooled.total_watermark_bytes = MAX_WATERMARK_BYTES;
    pooled.evict_watermarks_to_budget("b");
    assert_eq!(pooled.watermarks.len(), 2);

    // Over budget with 2 entries evicts the non-kept entry even when kept is older.
    pooled.total_watermark_bytes = MAX_WATERMARK_BYTES + 1;
    pooled.evict_watermarks_to_budget("a");
    assert!(pooled.watermarks.contains_key("a"));
    assert!(!pooled.watermarks.contains_key("b"));

    // A single entry over budget must not be evicted when len == 1.
    pooled.total_watermark_bytes = MAX_WATERMARK_BYTES + 1;
    pooled.evict_watermarks_to_budget("other");
    assert_eq!(pooled.watermarks.len(), 1);
}

#[test]
fn recover_and_fast_path_append_propagate_write_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());
    let seed = vec![Message::user("hello")];
    store
        .persist_session("rec-err", &seed, Some("gpt-5"), Some("desktop"), None, None)
        .unwrap();
    let conn = Connection::open(store.db_path()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER block_msg_ins BEFORE INSERT ON messages
         BEGIN SELECT RAISE(ABORT, 'msg insert blocked'); END;",
    )
    .unwrap();
    let err = store
        .persist_session(
            "rec-err",
            &[Message::user("hello"), Message::assistant("next")],
            Some("gpt-5"),
            Some("desktop"),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.to_string().contains("msg insert blocked"));

    conn.execute_batch(
        "DROP TRIGGER block_msg_ins;
         CREATE TRIGGER block_sess_upd BEFORE UPDATE ON sessions
         BEGIN SELECT RAISE(ABORT, 'session upd blocked'); END;",
    )
    .unwrap();
    let err = store
        .recover_local_prompt("rec-err", seed, "more".into(), Some("gpt-5"))
        .unwrap_err();
    assert!(err.to_string().contains("session upd blocked"));
    conn.execute_batch("DROP TRIGGER block_sess_upd").unwrap();
}
