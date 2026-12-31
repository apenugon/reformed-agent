// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Regression tests for secondary SQLite indexes, pooled connections, and
//! prefix-watermark incremental session flushing.

use super::*;
use hermes_core::{FunctionCall, Message, MessageRole, ToolCall, UsageStats};
use rusqlite::{params, Connection};
use serde_json::json;

fn query_plan(conn: &Connection, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Vec<String> {
    let plan_sql = format!("EXPLAIN QUERY PLAN {sql}");
    let mut stmt = conn.prepare(&plan_sql).unwrap();
    stmt.query_map(args, |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

fn plan_contains(plan: &[String], needle: &str) -> bool {
    plan.iter().any(|step| step.contains(needle))
}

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
fn legacy_db_without_secondary_indexes_upgrades_cleanly_in_one_transaction() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("sessions.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            model TEXT,
            platform TEXT DEFAULT 'cli',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            title TEXT,
            message_count INTEGER DEFAULT 0,
            system_prompt TEXT,
            parent_session_id TEXT,
            model_config TEXT,
            end_reason TEXT,
            ended_at TEXT,
            rewind_count INTEGER NOT NULL DEFAULT 0,
            spent_usd REAL NOT NULL DEFAULT 0,
            budget_pending INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT,
            tool_call_id TEXT,
            name TEXT,
            tool_calls TEXT,
            reasoning_content TEXT,
            created_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (session_id) REFERENCES sessions(id)
        );
        CREATE TABLE state_meta (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE request_usage (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            prompt_tokens INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0,
            cache_read_tokens INTEGER NOT NULL DEFAULT 0,
            cache_write_tokens INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX idx_messages_session ON messages(session_id);
        CREATE INDEX idx_request_usage_session ON request_usage(session_id, id);
        CREATE INDEX idx_messages_session_active ON messages(session_id, active, id);
        INSERT INTO sessions (id, model, platform, created_at, updated_at, message_count)
            VALUES ('legacy-1', 'gpt-5', 'cli', '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z', 1);
        INSERT INTO messages (session_id, role, content, created_at, active)
            VALUES ('legacy-1', 'user', 'legacy index upgrade needle', '2026-01-01T00:00:00Z', 1);",
    )
    .unwrap();
    assert!(!SessionPersistence::base_schema_ready(&conn).unwrap());
    drop(conn);

    let store = SessionPersistence::new(tmp.path());
    store.ensure_db().unwrap();

    let conn = Connection::open(&db_path).unwrap();
    assert!(SessionPersistence::base_schema_ready(&conn).unwrap());
    for idx in [
        "idx_messages_session_active_role",
        "idx_sessions_created_id",
        "idx_sessions_parent",
        "idx_sessions_updated",
        "idx_sessions_interactive_updated",
    ] {
        let present: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
                [idx],
                |row| row.get(0),
            )
            .unwrap();
        assert!(present, "missing upgraded index {idx}");
    }

    let loaded = store.load_session("legacy-1").unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].role, MessageRole::User);
    assert_eq!(
        loaded[0].content.as_deref(),
        Some("legacy index upgrade needle")
    );
    let fts_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messages_fts WHERE messages_fts MATCH 'needle'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(fts_hits, 1);
}

#[test]
fn explain_query_plan_uses_secondary_indexes_for_hot_queries() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());
    store.ensure_db().unwrap();

    let conn = Connection::open(store.db_path()).unwrap();
    for i in 0..40 {
        let ts = format!("2026-05-01T10:{:02}:00Z", i % 60);
        let parent = (i > 0 && i % 5 == 0).then(|| format!("s-{:03}", i - 1));
        let end_reason = (i % 5 == 4).then_some("compression");
        conn.execute(
            "INSERT INTO sessions (id, model, platform, created_at, updated_at, parent_session_id, end_reason)
             VALUES (?1, 'gpt-5', 'desktop', ?2, ?2, ?3, ?4)",
            params![format!("s-{i:03}"), ts, parent, end_reason],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at, active)
             VALUES (?1, 'user', 'hello', ?2, 1)",
            params![format!("s-{i:03}"), ts],
        )
        .unwrap();
    }

    let list_sql = format!(
        "SELECT p.id, p.title, p.platform, p.created_at, p.updated_at, p.message_count,
                (SELECT substr(ltrim(m.content, ' ' || char(9, 10, 13)), 1, ?3)
                 FROM messages m
                 WHERE m.session_id = p.id AND m.role = 'user' AND m.active = 1
                 ORDER BY m.id LIMIT 1)
         FROM (SELECT * FROM sessions WHERE COALESCE(platform, '') <> 'tool'
                 AND COALESCE(end_reason, '') <> 'compression'
                 AND NOT {CHAT_PLATFORM_ROW}
               ORDER BY created_at DESC, id DESC LIMIT ?1 OFFSET ?2) p
         ORDER BY p.created_at DESC, p.id DESC"
    );
    let list_plan = query_plan(&conn, &list_sql, &[&21i64, &0i64, &120i64]);
    assert!(
        plan_contains(&list_plan, "idx_sessions_created_id"),
        "expected idx_sessions_created_id in {list_plan:?}"
    );
    assert!(
        plan_contains(&list_plan, "idx_messages_session_active_role"),
        "expected idx_messages_session_active_role in {list_plan:?}"
    );
    assert!(
        !plan_contains(&list_plan, "TEMP B-TREE"),
        "unexpected temp B-tree in list_session_page: {list_plan:?}"
    );

    let recent_interactive_sql = format!(
        "SELECT s.id, s.updated_at FROM sessions s
         WHERE s.platform IN ('cli', 'tui', 'desktop')
           AND COALESCE(s.end_reason, '') <> 'compression'
           AND NOT {CHAT_PLATFORM_ROW}
           AND EXISTS (SELECT 1 FROM messages m WHERE m.session_id = s.id
                       AND m.role = 'user' AND m.active = 1)"
    );
    let interactive_plan = query_plan(&conn, &recent_interactive_sql, &[]);
    assert!(
        plan_contains(&interactive_plan, "idx_sessions_interactive_updated"),
        "expected idx_sessions_interactive_updated in {interactive_plan:?}"
    );
    assert!(
        plan_contains(
            &interactive_plan,
            "COVERING INDEX idx_messages_session_active_role"
        ),
        "expected covering message index in {interactive_plan:?}"
    );

    let tip_sql = "SELECT c.id, c.model_config, c.platform
         FROM sessions c
         JOIN sessions p ON p.id = c.parent_session_id
         WHERE c.parent_session_id = ?1
           AND p.end_reason = 'compression'";
    let tip_plan = query_plan(&conn, tip_sql, &[&"s-004"]);
    assert!(
        plan_contains(&tip_plan, "idx_sessions_parent"),
        "expected idx_sessions_parent in {tip_plan:?}"
    );

    let prune_update_plan = query_plan(
        &conn,
        "UPDATE sessions SET parent_session_id = NULL WHERE parent_session_id = ?1",
        &[&"s-004"],
    );
    assert!(
        plan_contains(&prune_update_plan, "idx_sessions_parent"),
        "expected idx_sessions_parent in {prune_update_plan:?}"
    );

    let delete_empty_plan = query_plan(
        &conn,
        "DELETE FROM sessions
         WHERE id = ?1
           AND NULLIF(TRIM(title), '') IS NULL
           AND NOT EXISTS (SELECT 1 FROM messages WHERE messages.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM sessions child WHERE child.parent_session_id = sessions.id)",
        &[&"s-004"],
    );
    assert!(
        plan_contains(&delete_empty_plan, "COVERING INDEX idx_sessions_parent"),
        "expected covering idx_sessions_parent in {delete_empty_plan:?}"
    );

    let recent_search_plan = query_plan(
        &conn,
        "SELECT s.id, s.updated_at FROM sessions s
         LEFT JOIN sessions p ON p.id = s.parent_session_id
         WHERE COALESCE(s.platform, '') NOT IN ('tool', 'internal')
         ORDER BY s.updated_at DESC
         LIMIT ?1",
        &[&128i64],
    );
    assert!(
        plan_contains(&recent_search_plan, "idx_sessions_updated"),
        "expected idx_sessions_updated in {recent_search_plan:?}"
    );
    assert!(
        !plan_contains(&recent_search_plan, "TEMP B-TREE"),
        "unexpected temp B-tree in recent search: {recent_search_plan:?}"
    );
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

    // Case 3: Direct stale watermark with matching fingerprints but wrong DB count/max_id
    // exercises the in-transaction `(COUNT(*), MAX(id))` defense-in-depth fallback.
    let conn = Connection::open(writer_a.db_path()).unwrap();
    let stale_wm = PrefixWatermark {
        fingerprints: history[..2]
            .iter()
            .map(SessionPersistence::message_fingerprint)
            .collect(),
        max_id: 999_999,
        last_used: 0,
    };
    let refreshed = SessionPersistence::flush_messages_to_session_db_cached(
        &conn,
        "shared",
        &history,
        Some(&stale_wm),
    )
    .unwrap();
    assert_eq!(refreshed.fingerprints.len(), history.len());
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
fn wal_mode_configures_synchronous_normal_while_delete_mode_preserves_full() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SessionPersistence::new(tmp.path());
    store.ensure_db().unwrap();

    // Default DELETE mode preserves SQLite's FULL synchronous durability (2).
    {
        let guard = store.lock_pool();
        let pooled = guard.as_ref().expect("pool initialized");
        assert!(!pooled.wal_synchronous_normal);
        let sync_mode: i64 = pooled
            .conn
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sync_mode, 2);
    }

    // Switching the database to WAL mode externally causes the next ensured operation to
    // detect data_version change, reopen, and configure synchronous = NORMAL (1).
    let ext = Connection::open(store.db_path()).unwrap();
    let mode: String = ext
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    drop(ext);

    let usage = UsageStats {
        prompt_tokens: 100,
        completion_tokens: 50,
        total_tokens: 150,
        estimated_cost: None,
        cache_read_tokens: 20,
        cache_write_tokens: 10,
    };
    for _ in 0..5 {
        store
            .record_request_usage("wal-sess", "anthropic", "model", &usage)
            .unwrap();
    }
    {
        let guard = store.lock_pool();
        let pooled = guard.as_ref().expect("pool initialized");
        assert!(pooled.wal_synchronous_normal);
        let sync_mode: i64 = pooled
            .conn
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sync_mode, 1);
    }

    // Also exercise prune_sessions when the database is in WAL mode.
    store
        .persist_session("wal-old", &[Message::user("old")], None, None, None, None)
        .unwrap();
    let conn = Connection::open(store.db_path()).unwrap();
    conn.execute(
        "UPDATE sessions SET updated_at = '2000-01-01T00:00:00Z' WHERE id = 'wal-old'",
        [],
    )
    .unwrap();
    drop(conn);
    assert_eq!(store.prune_sessions(30).unwrap(), 1);
    assert_eq!(
        store
            .summarize_session_usage("wal-sess")
            .unwrap()
            .request_count,
        5
    );
}

#[test]
fn pooled_connection_handles_poison_eviction_and_windows_tempdir_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("sessions.db");
    let store = SessionPersistence::new(tmp.path());
    store
        .persist_session("s1", &[Message::user("hello")], None, None, None, None)
        .unwrap();

    // Simulate a thread panicking while holding the pool mutex; subsequent operations must
    // recover cleanly without panicking and discard the potentially dirty connection.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = store.pool.lock().unwrap();
        panic!("simulated panic holding pool mutex");
    }));
    assert!(store.pool.is_poisoned());
    assert_eq!(store.load_session("s1").unwrap().len(), 1);
    assert!(store.has_session("s1").unwrap());

    // Overwriting the database with non-SQLite bytes must evict the cached handle cleanly
    // across both with_ensured_db and with_existing_conn paths.
    store.evict_pooled_connection();
    std::fs::remove_file(&db_path).unwrap();
    store
        .persist_session(
            "recreated",
            &[Message::user("fresh")],
            None,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(store.load_session("recreated").unwrap().len(), 1);

    // Non-database error via with_existing_conn triggers should_evict_result and clears pool.
    let bad_dir = tempfile::tempdir().unwrap();
    let bad_store = SessionPersistence::new(bad_dir.path());
    bad_store
        .persist_session("ok", &[Message::user("ok")], None, None, None, None)
        .unwrap();
    assert!(bad_store.get_session_model("ok").unwrap().is_some());
    std::fs::write(bad_store.db_path(), b"not a sqlite database file").unwrap();
    assert!(bad_store.get_session_model("ok").is_err());
    assert!(bad_store.lock_pool().is_none());

    // Dropping SessionPersistence releases handles so TempDir deletion succeeds on Windows.
    let wal_tmp = tempfile::tempdir().unwrap();
    {
        let wal_store = SessionPersistence::new(wal_tmp.path());
        wal_store.ensure_db().unwrap();
        let conn = Connection::open(wal_store.db_path()).unwrap();
        conn.query_row("PRAGMA journal_mode = WAL", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap();
        drop(conn);
        wal_store
            .persist_session("wal-drop", &[Message::user("bye")], None, None, None, None)
            .unwrap();
    }
    wal_tmp
        .close()
        .expect("TempDir cleanup must succeed with zero leaked SQLite handles");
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
