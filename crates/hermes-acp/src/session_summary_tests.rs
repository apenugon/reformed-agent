// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

#[test]
fn with_session_has_session_and_append_history_operate_in_place() {
    let mgr = SessionManager::new();
    assert!(!mgr.has_session("missing"));
    assert!(mgr.with_session("missing", |s| s.cwd.clone()).is_none());
    assert!(!mgr.append_history("missing", serde_json::json!({"role": "user"})));
    assert!(mgr
        .append_history_and_snapshot("missing", serde_json::json!({"role": "user"}))
        .is_none());

    let sid = mgr.create_session("/repo").session_id;
    assert!(mgr.has_session(&sid));
    assert_eq!(
        mgr.with_session(&sid, |s| s.cwd.clone()).as_deref(),
        Some("/repo")
    );
    assert!(mgr.append_history(&sid, serde_json::json!({"role": "user", "content": "one"})));
    let snap = mgr
        .append_history_and_snapshot(
            &sid,
            serde_json::json!({"role": "assistant", "content": "two"}),
        )
        .expect("snapshot");
    assert_eq!(snap.history.len(), 2);

    // Mutating while a snapshot is held triggers copy-on-write isolation.
    assert!(mgr.append_history(
        &sid,
        serde_json::json!({"role": "user", "content": "three"})
    ));
    assert_eq!(snap.history.len(), 2, "held snapshot remains isolated");
    assert_eq!(mgr.with_session(&sid, |s| s.history.len()), Some(3));
}

fn seed_summary_sessions(mgr: &SessionManager) -> (String, String, String) {
    let s1 = mgr.create_session_with_meta(
        "/work",
        SessionMetaUpdate {
            profile: Some("alpha".into()),
            ..SessionMetaUpdate::default()
        },
    );
    let s2 = mgr.create_session_with_meta(
        "/work",
        SessionMetaUpdate {
            profile: Some("alpha".into()),
            ..SessionMetaUpdate::default()
        },
    );
    let s3 = mgr.create_session_with_meta(
        "/work",
        SessionMetaUpdate {
            profile: Some("beta".into()),
            ..SessionMetaUpdate::default()
        },
    );
    let _other = mgr.create_session("/other");
    {
        let mut sessions = mgr.sessions.lock_or_recover();
        Arc::make_mut(sessions.get_mut(&s1.session_id).unwrap()).updated_at = 100;
        Arc::make_mut(sessions.get_mut(&s2.session_id).unwrap()).updated_at = 100;
        Arc::make_mut(sessions.get_mut(&s3.session_id).unwrap()).updated_at = 200;
    }
    (s1.session_id, s2.session_id, s3.session_id)
}

#[test]
fn list_session_summaries_filters_sorts_and_paginates_without_cloning_history() {
    let mgr = SessionManager::new();
    let (id1, id2, id3) = seed_summary_sessions(&mgr);

    let (all_work, cursor_none) =
        mgr.list_session_summaries(Some("/work"), None, None, 10, |s| s.session_id.clone());
    assert!(cursor_none.is_none());
    let mut expected_tie = vec![id1, id2];
    expected_tie.sort();
    assert_eq!(all_work[0], id3);
    assert_eq!(&all_work[1..], expected_tie.as_slice());

    let (page1, next) = mgr.list_session_summaries(Some("/work"), Some("alpha"), None, 1, |s| {
        s.session_id.clone()
    });
    assert_eq!(page1, vec![expected_tie[0].clone()]);
    assert_eq!(next.as_deref(), Some(expected_tie[0].as_str()));

    let (page2, next2) =
        mgr.list_session_summaries(Some("/work"), Some("alpha"), next.as_deref(), 1, |s| {
            s.session_id.clone()
        });
    assert_eq!(page2, vec![expected_tie[1].clone()]);
    assert!(next2.is_none());
}

#[test]
fn list_session_summaries_handles_unknown_cursor_and_zero_page() {
    let mgr = SessionManager::new();
    mgr.create_session("/work");

    let (unknown, unknown_next) =
        mgr.list_session_summaries(None, None, Some("does-not-exist"), 10, |s| {
            s.session_id.clone()
        });
    assert!(unknown.is_empty());
    assert!(unknown_next.is_none());

    let (zero_page, zero_next) =
        mgr.list_session_summaries(None, None, None, 0, |s| s.session_id.clone());
    assert!(zero_page.is_empty());
    assert!(zero_next.is_none());
}

#[test]
fn save_session_skips_when_unconfigured_and_persists_when_configured() {
    let plain = SessionManager::new();
    let plain_id = plain.create_session("/tmp").session_id;
    plain.save_session(&plain_id);
    plain.save_session("missing");

    let saved = Arc::new(Mutex::new(Vec::<String>::new()));
    let saved_cb = Arc::clone(&saved);
    let persisted = SessionManager::new().with_persist_callback(move |state| {
        saved_cb
            .lock()
            .expect("saved lock")
            .push(state.session_id.clone());
    });
    let sid = persisted.create_session("/tmp").session_id;
    saved.lock().expect("saved lock").clear();

    persisted.save_session("missing");
    assert!(saved.lock().expect("saved lock").is_empty());

    persisted.save_session(&sid);
    assert_eq!(*saved.lock().expect("saved lock"), vec![sid]);
}

#[test]
fn list_session_states_still_returns_full_cloned_states() {
    let mgr = SessionManager::new();
    let sid = mgr.create_session("/repo").session_id;
    mgr.append_history(&sid, serde_json::json!({"role": "user", "content": "hi"}));
    let states = mgr.list_session_states();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].session_id, sid);
    assert_eq!(states[0].history.len(), 1);
}

#[test]
fn session_phase_as_str_matches_serde_serialization() {
    for phase in [
        SessionPhase::Created,
        SessionPhase::Active,
        SessionPhase::Idle,
        SessionPhase::Completed,
        SessionPhase::Cancelled,
        SessionPhase::Failed,
    ] {
        assert_eq!(
            serde_json::to_value(phase).expect("serialize phase"),
            serde_json::Value::String(phase.as_str().to_string()),
        );
    }
}
