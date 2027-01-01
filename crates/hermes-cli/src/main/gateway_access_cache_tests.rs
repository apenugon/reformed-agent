// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::path::Path;
use std::sync::Arc;

use hermes_config::{GatewayConfig, LlmProviderConfig};
use hermes_core::Message;
use hermes_gateway::GatewayRuntimeContext;

use super::*;

fn sample_gateway_fixture(home: &Path, api_key: &str) -> (GatewayConfig, GatewayRuntimeContext) {
    let mut cfg = GatewayConfig {
        model: Some("openai:gpt-4o".into()),
        home_dir: Some(home.to_string_lossy().to_string()),
        prefill_messages_file: Some("prefill.json".into()),
        ..Default::default()
    };
    cfg.llm_providers.insert(
        "openai".into(),
        LlmProviderConfig {
            api_key: Some(api_key.into()),
            base_url: Some("http://127.0.0.1:18101/v1".into()),
            ..Default::default()
        },
    );
    let ctx = GatewayRuntimeContext {
        platform: "telegram".into(),
        session_key: "telegram:cache-room".into(),
        session_generation: Some(hermes_tools::gateway_approval::SessionGeneration::default()),
        user_id: "user-1".into(),
        personality: Some("concise".into()),
        provider: Some("openai".into()),
        service_tier: Some("flex".into()),
        ..Default::default()
    };
    (cfg, ctx)
}

#[test]
fn gateway_agent_builder_reuses_and_invalidates_provider_and_prefill() {
    let dir = tempfile::tempdir().expect("tempdir");
    let prefill = dir.path().join("prefill.json");
    std::fs::write(&prefill, r#"[{"role":"user","content":"gw-v1"}]"#).expect("write prefill v1");
    let (mut cfg, ctx) = sample_gateway_fixture(dir.path(), "gw-cred-reuse-1");
    let tools = Arc::new(hermes_agent::agent_loop::ToolRegistry::new());

    let a1 = build_agent_for_gateway_context(&cfg, &ctx, Arc::clone(&tools));
    let a2 = build_agent_for_gateway_context(&cfg, &ctx, Arc::clone(&tools));
    assert!(Arc::ptr_eq(&a1.llm_provider, &a2.llm_provider));
    assert_eq!(
        a2.config.prefill_messages[0].content.as_deref(),
        Some("gw-v1")
    );
    assert_eq!(a2.config.platform.as_deref(), Some("telegram"));
    assert_eq!(a2.config.personality.as_deref(), Some("concise"));
    assert_eq!(
        a2.config
            .extra_body
            .as_ref()
            .and_then(|v| v.get("service_tier"))
            .and_then(|v| v.as_str()),
        Some("flex")
    );

    cfg.llm_providers.get_mut("openai").unwrap().api_key = Some("gw-cred-2".into());
    let a3 = build_agent_for_gateway_context(&cfg, &ctx, Arc::clone(&tools));
    assert!(!Arc::ptr_eq(&a1.llm_provider, &a3.llm_provider));

    std::fs::write(&prefill, r#"[{"role":"user","content":"gw-v2"}]"#).expect("write prefill v2");
    let a4 = build_agent_for_gateway_context(&cfg, &ctx, tools);
    assert_eq!(
        a4.config.prefill_messages[0].content.as_deref(),
        Some("gw-v2")
    );
}

#[test]
fn gateway_agent_builder_hydrates_persisted_session_prompt() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("prefill.json"), "[]").expect("write empty prefill");
    let (cfg, ctx) = sample_gateway_fixture(dir.path(), "gw-cred-hydrate-1");
    let tools = Arc::new(hermes_agent::agent_loop::ToolRegistry::new());

    let before = build_agent_for_gateway_context(&cfg, &ctx, Arc::clone(&tools));
    assert!(before.config.stored_system_prompt.is_none());

    let result = hermes_core::AgentResult {
        messages: vec![
            Message::system("persisted gateway prompt"),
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
    };
    let (session_key, conversation) = ctx.stored_session();
    persist_gateway_result(
        cfg.home_dir.as_deref(),
        session_key,
        conversation,
        &result,
        hermes_agent::session_persistence::PromptSettings {
            model: &before.config.model,
            personality: before.config.personality.as_deref(),
        },
        &ctx.platform,
    );

    let after = build_agent_for_gateway_context(&cfg, &ctx, tools);
    assert_eq!(
        after.config.stored_system_prompt.as_deref(),
        Some("persisted gateway prompt")
    );
}
