// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::net::SocketAddr;
use std::sync::Arc;

use hermes_config::{CheapModelRouteConfig, GatewayConfig, LlmProviderConfig};
use hermes_core::Message;
use hermes_gateway::GatewayRuntimeContext;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::*;

fn sample_http_result(prompt: &str) -> hermes_core::AgentResult {
    hermes_core::AgentResult {
        messages: vec![
            Message::system(prompt),
            Message::user("hi"),
            Message::assistant("ok"),
        ],
        finished_naturally: true,
        total_turns: 1,
        tool_errors: Vec::new(),
        usage: None,
        interrupted: false,
        reply_cut_off: false,
        session_cost_usd: None,
        session_started_hooks_fired: false,
        compressed_transcripts: Vec::new(),
    }
}

async fn spawn_loopback_mock_llm() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let body = r#"{"id":"c1","object":"chat.completion","created":1,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"pong"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
            body.len(),
            body
        );
        while let Ok((mut stream, _)) = listener.accept().await {
            let reply = resp.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(reply.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, server)
}

#[test]
fn http_provider_cache_reuses_and_invalidates_on_credential_model_and_base_url_changes() {
    let mut cfg = GatewayConfig {
        model: Some("openai:gpt-4o".into()),
        ..Default::default()
    };
    cfg.llm_providers.insert(
        "openai".into(),
        LlmProviderConfig {
            api_key: Some("cred-alpha-1".into()),
            base_url: Some("http://127.0.0.1:18001/v1".into()),
            request_timeout_seconds: Some(15.0),
            ..Default::default()
        },
    );

    let p1 = build_provider(&cfg, "openai:gpt-4o");
    let p2 = build_provider(&cfg, "openai:gpt-4o");
    assert!(
        Arc::ptr_eq(&p1, &p2),
        "identical inputs must reuse provider"
    );

    cfg.llm_providers.get_mut("openai").unwrap().api_key = Some("cred-beta-2".into());
    let p3 = build_provider(&cfg, "openai:gpt-4o");
    assert!(
        !Arc::ptr_eq(&p1, &p3),
        "credential rotation must invalidate"
    );

    let p4 = build_provider(&cfg, "openai:gpt-4.1");
    assert!(!Arc::ptr_eq(&p3, &p4), "model change must invalidate");

    cfg.llm_providers.get_mut("openai").unwrap().base_url =
        Some("http://127.0.0.1:18002/v1".into());
    let p5 = build_provider(&cfg, "openai:gpt-4.1");
    assert!(!Arc::ptr_eq(&p4, &p5), "base_url change must invalidate");
}

#[test]
fn http_agent_config_maps_smart_routing_and_invalidates_edited_prefill() {
    let dir = tempfile::tempdir().expect("tempdir");
    let prefill = dir.path().join("prefill.json");
    std::fs::write(&prefill, r#"[{"role":"user","content":"turn-one"}]"#).expect("write v1");

    let mut cfg = GatewayConfig {
        home_dir: Some(dir.path().to_string_lossy().to_string()),
        prefill_messages_file: Some("prefill.json".into()),
        ..Default::default()
    };
    cfg.smart_model_routing.enabled = true;
    cfg.smart_model_routing.cheap_model = Some(CheapModelRouteConfig {
        provider: Some("openai".into()),
        model: Some("gpt-4o-mini".into()),
        base_url: Some("http://127.0.0.1:18003/v1".into()),
        api_key_env: Some("TEST_CHEAP_ENV".into()),
    });

    let ac1 = build_agent_config(&cfg, "openai:gpt-4o");
    assert_eq!(ac1.prefill_messages[0].content.as_deref(), Some("turn-one"));
    assert_eq!(
        ac1.smart_model_routing
            .cheap_model
            .as_ref()
            .and_then(|m| m.model.as_deref()),
        Some("gpt-4o-mini")
    );

    std::fs::write(&prefill, r#"[{"role":"user","content":"turn-two"}]"#).expect("write v2");
    let ac2 = build_agent_config(&cfg, "openai:gpt-4o");
    assert_eq!(ac2.prefill_messages[0].content.as_deref(), Some("turn-two"));
}

#[test]
fn http_gateway_agent_reuses_provider_and_hydrates_updated_session_prompt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = GatewayConfig {
        model: Some("openai:gpt-4o".into()),
        home_dir: Some(dir.path().to_string_lossy().to_string()),
        ..Default::default()
    };
    cfg.llm_providers.insert(
        "openai".into(),
        LlmProviderConfig {
            api_key: Some("cred-http-ctx".into()),
            base_url: Some("http://127.0.0.1:18004/v1".into()),
            ..Default::default()
        },
    );
    let ctx = GatewayRuntimeContext {
        platform: HTTP_PLATFORM.into(),
        session_key: "http:cache-test".into(),
        session_generation: Some(hermes_tools::gateway_approval::SessionGeneration::default()),
        ..Default::default()
    };
    let tools = Arc::new(AgentToolRegistry::new());
    let agent1 = build_agent_for_gateway_context(&cfg, &ctx, Arc::clone(&tools));
    let agent2 = build_agent_for_gateway_context(&cfg, &ctx, Arc::clone(&tools));
    assert!(Arc::ptr_eq(&agent1.llm_provider, &agent2.llm_provider));
    assert!(agent2.config.stored_system_prompt.is_none());

    let (session_key, conversation) = ctx.stored_session();
    persist_gateway_result(
        cfg.home_dir.as_deref(),
        session_key,
        conversation,
        &sample_http_result("stored http prompt"),
        hermes_agent::session_persistence::PromptSettings {
            model: &agent1.config.model,
            personality: agent1.config.personality.as_deref(),
        },
        HTTP_PLATFORM,
    );

    let agent3 = build_agent_for_gateway_context(&cfg, &ctx, tools);
    assert_eq!(
        agent3.config.stored_system_prompt.as_deref(),
        Some("stored http prompt")
    );
}

#[tokio::test]
async fn cached_http_provider_completes_repeated_loopback_requests() {
    let (addr, server) = spawn_loopback_mock_llm().await;
    let mut cfg = GatewayConfig {
        model: Some("openai:gpt-4o".into()),
        ..Default::default()
    };
    cfg.llm_providers.insert(
        "openai".into(),
        LlmProviderConfig {
            api_key: Some("cred-loopback".into()),
            base_url: Some(format!("http://{addr}/v1")),
            ..Default::default()
        },
    );

    let msg = [Message::user("ping")];
    let p1 = build_provider(&cfg, "openai:gpt-4o");
    let p2 = build_provider(&cfg, "openai:gpt-4o");
    assert!(Arc::ptr_eq(&p1, &p2));
    for _ in 0..3 {
        let out = p2
            .chat_completion(&msg, &[], None, None, Some("gpt-4o"), None)
            .await
            .expect("chat completion");
        assert_eq!(out.message.content.as_deref(), Some("pong"));
    }
    server.abort();
}
