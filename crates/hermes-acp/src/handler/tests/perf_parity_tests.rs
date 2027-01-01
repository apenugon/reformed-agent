// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

fn reference_session_title(history: &[Value]) -> Option<String> {
    history.iter().find_map(|message| {
        let role = message.get("role").and_then(Value::as_str)?;
        if role != "user" {
            return None;
        }
        let content = message.get("content")?;
        let text = if let Some(text) = content.as_str() {
            text.to_string()
        } else if let Some(parts) = content.as_array() {
            parts
                .iter()
                .filter_map(|part| part.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            String::new()
        };
        let title = text.split_whitespace().collect::<Vec<_>>().join(" ");
        (!title.is_empty()).then(|| {
            if title.chars().count() > 80 {
                format!("{}...", title.chars().take(77).collect::<String>())
            } else {
                title
            }
        })
    })
}

#[test]
fn bounded_session_title_matches_reference_across_edge_cases() {
    let cases = [
        vec![json!({"role": "user", "content": "   \t\n  "})],
        vec![json!({"role": "user", "content": "a".repeat(77)})],
        vec![json!({"role": "user", "content": "a".repeat(80)})],
        vec![json!({"role": "user", "content": "a".repeat(81)})],
        vec![json!({"role": "user", "content": format!("{} b", "a".repeat(80))})],
        vec![json!({"role": "user", "content": format!("{}   {}", "a".repeat(76), "bbbbb")})],
        vec![json!({"role": "user", "content": "é".repeat(85)})],
        vec![json!({
            "role": "user",
            "content": [
                {"text": "  hello   world  "},
                {"type": "image"},
                {"text": "x".repeat(90)}
            ]
        })],
        vec![
            json!({"role": "assistant", "content": "skip me"}),
            json!({"role": "user", "content": 42}),
            json!({"role": "user", "content": "second user turn"}),
        ],
    ];
    for history in cases {
        assert_eq!(
            session_title_from_history(&history),
            reference_session_title(&history),
            "mismatch for {history:?}"
        );
    }
}

fn assert_work_session_wire_row(row: &Value, session_id: &str) {
    assert_eq!(row["sessionId"], session_id);
    assert_eq!(row["session_id"], session_id);
    assert_eq!(row["cwd"], "/repo");
    assert_eq!(row["model"], "gpt-4o");
    assert_eq!(row["provider"], "openai");
    assert_eq!(row["apiMode"], "responses");
    assert_eq!(row["baseUrl"], "https://api.example.test/v1");
    assert_eq!(row["profile"], "work");
    assert_eq!(row["home"], "/profiles/work");
    assert_eq!(row["historyLen"], 1);
    assert_eq!(row["title"], "Build ACP summary view");
}

#[tokio::test]
async fn list_sessions_filters_profile_and_projects_wire_fields() {
    let handler = make_handler();
    let keep = handler.session_manager.create_session_with_meta(
        "/repo",
        SessionMetaUpdate {
            profile: Some("work".into()),
            home: Some("/profiles/work".into()),
            model: Some("gpt-4o".into()),
            provider: Some("openai".into()),
            api_mode: Some("responses".into()),
            base_url: Some("https://api.example.test/v1".into()),
            ..SessionMetaUpdate::default()
        },
    );
    handler.session_manager.set_history(
        &keep.session_id,
        vec![json!({"role": "user", "content": "Build ACP summary view"})],
    );
    handler.session_manager.create_session_with_meta(
        "/repo",
        SessionMetaUpdate {
            profile: Some("personal".into()),
            ..SessionMetaUpdate::default()
        },
    );

    let resp = handler
        .handle_request(AcpRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "session/list".into(),
            params: Some(json!({"cwd": "/repo", "profile": " work "})),
        })
        .await
        .result
        .expect("result");
    let rows = resp["sessions"].as_array().expect("sessions array");
    assert_eq!(rows.len(), 1);
    assert_work_session_wire_row(&rows[0], &keep.session_id);
    assert!(resp["nextCursor"].is_null());
}

#[tokio::test]
async fn list_sessions_unknown_cursor_returns_empty_page() {
    let handler = make_handler();
    handler.session_manager.create_session("/repo");
    let missing_cursor = handler
        .handle_request(AcpRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "session/list".into(),
            params: Some(json!({"cursor": "no-such-session"})),
        })
        .await
        .result
        .expect("result");
    assert!(missing_cursor["sessions"].as_array().unwrap().is_empty());
    assert!(missing_cursor["nextCursor"].is_null());
}

#[tokio::test]
async fn execute_prompt_turn_errors_when_session_is_missing() {
    let handler = make_handler();
    let err = handler
        .execute_prompt_turn("missing-session", "hi".into(), json!("hi"))
        .await
        .expect_err("missing session should error");
    assert_eq!(err, "Session not found: missing-session");
}

struct MutatingIsolationExecutor {
    sessions: Arc<SessionManager>,
}

#[async_trait::async_trait]
impl AcpPromptExecutor for MutatingIsolationExecutor {
    async fn execute_prompt(
        &self,
        session: &SessionState,
        user_text: &str,
        history: &[Value],
    ) -> Result<PromptExecutionOutput, String> {
        let initial_len = history.len();
        assert_eq!(session.history.len(), initial_len);
        // Concurrent metadata update whilst executor runs must not mutate snapshot.
        self.sessions.update_model(&session.session_id, "gpt-5.4");
        assert!(session.model.is_none(), "snapshot model stays isolated");
        assert_eq!(session.history.len(), initial_len);
        Ok(PromptExecutionOutput {
            response_text: format!("ok:{user_text}"),
            usage: None,
            total_turns: Some(1),
            events: Vec::new(),
            streamed_text: false,
        })
    }
}

#[tokio::test]
async fn prompt_turn_preserves_executor_snapshot_isolation_and_updates_history() {
    let sessions = Arc::new(SessionManager::new());
    let handler = HermesAcpHandler::new(
        Arc::clone(&sessions),
        Arc::new(EventSink::default()),
        Arc::new(PermissionStore::new()),
    )
    .with_prompt_executor(Arc::new(MutatingIsolationExecutor {
        sessions: Arc::clone(&sessions),
    }));
    let sid = create_session(&handler).await;

    let resp = handler
        .handle_request(AcpRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "session/prompt".into(),
            params: Some(json!({"sessionId": sid, "text": "check isolation"})),
        })
        .await;
    assert_eq!(resp.result.unwrap()["stopReason"], "end_turn");

    let state = sessions.get_session(&sid).expect("session");
    assert_eq!(state.model.as_deref(), Some("gpt-5.4"));
    assert_eq!(state.history.len(), 2);
    assert_eq!(state.history[0]["content"], "check isolation");
    assert_eq!(state.history[1]["content"], "ok:check isolation");
}
