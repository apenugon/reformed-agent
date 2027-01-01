// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use hermes_config::GatewayConfig;

use super::content_caches::{
    get_or_build_agent_config_template, get_or_build_agent_config_template_at,
    hydrate_chat_system_prompt_cached, load_prefill_messages_cached,
    load_prefill_messages_file_cached_at, SqliteRollbackStamp, MAX_PREFILL_CACHE_ENTRIES,
    PREFILL_CACHE,
};
use super::tests::{clear_all_caches, sample_agent_result};
use crate::agent_loop::AgentConfig;
use crate::memory_plugins::config_io::tests::EnvGuard;
use crate::memory_plugins::TEST_ENV_LOCK;
use crate::session_persistence::{persist_gateway_result, PromptSettings};

#[test]
fn prefill_cache_invalidates_same_tick_edits() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    assert!(load_prefill_messages_cached(&GatewayConfig::default()).is_empty());
    assert!(load_prefill_messages_file_cached_at(
        &tmp.path().join("missing.json"),
        SystemTime::now()
    )
    .is_empty());

    let path = tmp.path().join("prefill.json");
    std::fs::write(&path, r#"[{"role":"user","content":"aaaa"}]"#).expect("write v1");
    let cfg = GatewayConfig {
        home_dir: Some(tmp.path().to_string_lossy().to_string()),
        prefill_messages_file: Some("prefill.json".into()),
        ..Default::default()
    };
    assert_eq!(
        load_prefill_messages_cached(&cfg)[0].content.as_deref(),
        Some("aaaa")
    );
    assert_eq!(
        load_prefill_messages_cached(&cfg)[0].content.as_deref(),
        Some("aaaa")
    );

    std::fs::write(&path, r#"[{"role":"user","content":"bbbb"}]"#).expect("write v2");
    assert_eq!(
        load_prefill_messages_cached(&cfg)[0].content.as_deref(),
        Some("bbbb")
    );
}

#[test]
fn prefill_cache_reuses_settled_entries_and_bounds_lru() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("prefill.json");
    std::fs::write(&path, r#"[{"role":"user","content":"settled"}]"#).expect("write");
    let settled = SystemTime::now() + Duration::from_secs(60);

    assert_eq!(
        load_prefill_messages_file_cached_at(&path, settled)[0]
            .content
            .as_deref(),
        Some("settled")
    );
    assert_eq!(
        load_prefill_messages_file_cached_at(&path, settled)[0]
            .content
            .as_deref(),
        Some("settled")
    );

    for i in 0..(MAX_PREFILL_CACHE_ENTRIES + 2) {
        let p = tmp.path().join(format!("p{i}.json"));
        std::fs::write(&p, format!(r#"[{{"role":"user","content":"m{i}"}}]"#)).expect("write");
        let _ = load_prefill_messages_file_cached_at(&p, settled);
    }
    let promoted = load_prefill_messages_file_cached_at(&tmp.path().join("p2.json"), settled);
    assert_eq!(promoted[0].content.as_deref(), Some("m2"));
    assert_eq!(
        PREFILL_CACHE.lock().unwrap().len(),
        MAX_PREFILL_CACHE_ENTRIES
    );
}

#[test]
fn prompt_cache_reuses_and_invalidates_on_sqlite_commit() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut ac = AgentConfig {
        session_id: Some("http:chat-1".into()),
        model: "openai:gpt-4o".into(),
        ..Default::default()
    };
    hydrate_chat_system_prompt_cached(&mut ac, tmp.path(), "conv-1");
    assert!(ac.stored_system_prompt.is_none());
    hydrate_chat_system_prompt_cached(&mut ac, tmp.path(), "conv-1");
    assert!(ac.stored_system_prompt.is_none());

    let home_str = tmp.path().to_string_lossy().to_string();
    persist_gateway_result(
        Some(&home_str),
        "http:chat-1",
        Some("conv-1"),
        &sample_agent_result("persisted prompt v1"),
        PromptSettings {
            model: "openai:gpt-4o",
            personality: None,
        },
        "http",
    );
    hydrate_chat_system_prompt_cached(&mut ac, tmp.path(), "conv-1");
    assert_eq!(
        ac.stored_system_prompt.as_deref(),
        Some("persisted prompt v1")
    );
    hydrate_chat_system_prompt_cached(&mut ac, tmp.path(), "conv-2");
    assert!(ac.stored_system_prompt.is_none());
    hydrate_chat_system_prompt_cached(&mut ac, tmp.path(), "conv-1");
    assert_eq!(
        ac.stored_system_prompt.as_deref(),
        Some("persisted prompt v1")
    );
}

#[test]
fn prompt_cache_bypasses_blank_session_and_wal_mode() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut blank_cfg = AgentConfig {
        session_id: Some("   ".into()),
        stored_system_prompt: Some("stale".into()),
        ..Default::default()
    };
    hydrate_chat_system_prompt_cached(&mut blank_cfg, tmp.path(), "conv-1");
    assert!(blank_cfg.stored_system_prompt.is_none());

    let home_str = tmp.path().to_string_lossy().to_string();
    persist_gateway_result(
        Some(&home_str),
        "http:chat-wal",
        Some("conv-1"),
        &sample_agent_result("persisted wal prompt"),
        PromptSettings {
            model: "openai:gpt-4o",
            personality: None,
        },
        "http",
    );
    let wal_path = tmp.path().join("sessions.db-wal");
    std::fs::write(&wal_path, b"wal").expect("create wal");
    assert!(SqliteRollbackStamp::capture(tmp.path()).is_none());
    std::fs::remove_file(&wal_path).expect("remove wal");

    let wal_conn = rusqlite::Connection::open(tmp.path().join("sessions.db")).expect("open db");
    wal_conn
        .execute_batch("PRAGMA journal_mode=WAL;")
        .expect("enable WAL");
    drop(wal_conn);
    assert!(SqliteRollbackStamp::capture(tmp.path()).is_none());

    let mut ac = AgentConfig {
        session_id: Some("http:chat-wal".into()),
        model: "openai:gpt-4o".into(),
        ..Default::default()
    };
    hydrate_chat_system_prompt_cached(&mut ac, tmp.path(), "conv-1");
    assert_eq!(
        ac.stored_system_prompt.as_deref(),
        Some("persisted wal prompt")
    );
}

#[test]
fn prompt_cache_bypasses_non_dir_and_corrupt_db() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let not_a_dir = tmp.path().join("not-a-dir");
    std::fs::write(&not_a_dir, b"file").expect("write marker file");

    let mut ac = AgentConfig {
        session_id: Some("http:bad-home".into()),
        model: "openai:gpt-4o".into(),
        ..Default::default()
    };
    hydrate_chat_system_prompt_cached(&mut ac, &not_a_dir, "conv-1");
    assert!(ac.stored_system_prompt.is_none());

    let bad_dir = tempfile::tempdir().expect("bad dir");
    std::fs::write(bad_dir.path().join("sessions.db"), b"short").expect("write short");
    assert!(SqliteRollbackStamp::capture(bad_dir.path()).is_none());
    std::fs::write(bad_dir.path().join("sessions.db"), [0u8; 100]).expect("write zeros");
    assert!(SqliteRollbackStamp::capture(bad_dir.path()).is_none());
}

#[test]
fn agent_config_template_cache_tracks_prefill_and_missing_files() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let prefill = tmp.path().join("prefill.json");
    std::fs::write(&prefill, r#"[{"role":"user","content":"1111"}]"#).expect("write v1");

    let cfg = GatewayConfig {
        home_dir: Some(tmp.path().to_string_lossy().to_string()),
        prefill_messages_file: Some("prefill.json".into()),
        ..Default::default()
    };
    let builds = AtomicUsize::new(0);
    let build = |c: &GatewayConfig| {
        builds.fetch_add(1, Ordering::SeqCst);
        AgentConfig {
            prefill_messages: load_prefill_messages_cached(c),
            ..Default::default()
        }
    };

    let a1 = get_or_build_agent_config_template(&cfg, "openai:m1", || build(&cfg));
    let a2 = get_or_build_agent_config_template(&cfg, "openai:m1", || build(&cfg));
    assert_eq!(a1.prefill_messages[0].content.as_deref(), Some("1111"));
    assert_eq!(a2.prefill_messages[0].content.as_deref(), Some("1111"));
    assert_eq!(builds.load(Ordering::SeqCst), 1);

    std::fs::write(&prefill, r#"[{"role":"user","content":"2222"}]"#).expect("write v2");
    let a3 = get_or_build_agent_config_template(&cfg, "openai:m1", || build(&cfg));
    assert_eq!(a3.prefill_messages[0].content.as_deref(), Some("2222"));
    assert_eq!(builds.load(Ordering::SeqCst), 2);

    let missing = GatewayConfig {
        home_dir: Some(tmp.path().to_string_lossy().to_string()),
        prefill_messages_file: Some("missing.json".into()),
        ..Default::default()
    };
    let _ = get_or_build_agent_config_template(&missing, "openai:m1", || build(&missing));
    let _ = get_or_build_agent_config_template(&missing, "openai:m1", || build(&missing));
    assert_eq!(builds.load(Ordering::SeqCst), 4);
}

#[test]
fn agent_config_template_cache_invalidates_on_memory_disabled_and_model() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = GatewayConfig {
        home_dir: Some(tmp.path().to_string_lossy().to_string()),
        ..Default::default()
    };
    let builds = AtomicUsize::new(0);
    let build = || {
        builds.fetch_add(1, Ordering::SeqCst);
        AgentConfig::default()
    };
    let settled = SystemTime::now() + Duration::from_secs(60);

    let _ = get_or_build_agent_config_template_at(&cfg, "openai:m1", settled, build);
    assert_eq!(builds.load(Ordering::SeqCst), 1);
    std::fs::write(tmp.path().join(".memory_disabled"), "").expect("touch marker");
    let _ = get_or_build_agent_config_template_at(&cfg, "openai:m1", settled, build);
    let _ = get_or_build_agent_config_template_at(&cfg, "openai:m2", settled, build);
    let _ = get_or_build_agent_config_template_at(&cfg, "openai:m1", settled, build);
    assert_eq!(builds.load(Ordering::SeqCst), 3);
}

#[test]
fn racy_unreadable_prefill_and_ultra_home_bypass_or_invalidate() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let prefill_dir = tmp.path().join("unreadable-prefill");
    std::fs::create_dir_all(&prefill_dir).expect("mkdir prefill dir");

    assert!(load_prefill_messages_file_cached_at(&prefill_dir, SystemTime::now()).is_empty());
    assert!(PREFILL_CACHE.lock().unwrap().is_empty());

    let dir_cfg = GatewayConfig {
        home_dir: Some(tmp.path().to_string_lossy().to_string()),
        prefill_messages_file: Some("unreadable-prefill".into()),
        ..Default::default()
    };
    let builds = AtomicUsize::new(0);
    let build = || {
        builds.fetch_add(1, Ordering::SeqCst);
        AgentConfig::default()
    };
    let _ = get_or_build_agent_config_template(&dir_cfg, "openai:m1", build);
    let _ = get_or_build_agent_config_template(&dir_cfg, "openai:m1", build);
    assert_eq!(builds.load(Ordering::SeqCst), 2);

    let plain_cfg = GatewayConfig::default();
    let _h1 = EnvGuard::remove("HERMES_HOME");
    let _h2 = EnvGuard::remove("REFORMED_AGENT_HOME");
    let _u1 = EnvGuard::set("HERMES_AGENT_ULTRA_HOME", tmp.path().join("u1"));
    let _ = get_or_build_agent_config_template(&plain_cfg, "openai:m1", build);
    assert_eq!(builds.load(Ordering::SeqCst), 3);
    let _u2 = EnvGuard::set("HERMES_AGENT_ULTRA_HOME", tmp.path().join("u2"));
    let _ = get_or_build_agent_config_template(&plain_cfg, "openai:m1", build);
    assert_eq!(builds.load(Ordering::SeqCst), 4);
}
