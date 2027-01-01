// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use futures::stream::BoxStream;
use hermes_config::{GatewayConfig, LlmProviderConfig};
use hermes_core::{
    AgentError, AgentResult, LlmProvider, LlmResponse, Message, StreamChunk, ToolSchema,
};
use serde_json::Value;

use super::content_caches::{AGENT_CONFIG_CACHE, PREFILL_CACHE, PROMPT_CACHE};
use super::{
    capture_managed_policy_stamp, get_or_build_provider, get_or_build_provider_at,
    sha256_file_bytes, zdr_env_result_required, OAuthTokenLookup, PathStamp, ProviderCacheInput,
    MANAGED_POLICY_TTL, MAX_PROVIDER_CACHE_ENTRIES, PROVIDER_CACHE,
};
use crate::local_policy::CloudEscalationPolicy;
use crate::memory_plugins::config_io::tests::EnvGuard;
use crate::memory_plugins::TEST_ENV_LOCK;

struct DummyProvider(usize);

#[async_trait]
impl LlmProvider for DummyProvider {
    async fn chat_completion(
        &self,
        _messages: &[Message],
        _tools: &[ToolSchema],
        _max_tokens: Option<u32>,
        _temperature: Option<f64>,
        _model: Option<&str>,
        _extra_body: Option<&Value>,
    ) -> Result<LlmResponse, AgentError> {
        Ok(LlmResponse {
            message: Message::assistant(format!("p{}", self.0)),
            usage: None,
            model: "dummy".into(),
            finish_reason: Some("stop".into()),
        })
    }

    fn chat_completion_stream(
        &self,
        _messages: &[Message],
        _tools: &[ToolSchema],
        _max_tokens: Option<u32>,
        _temperature: Option<f64>,
        _model: Option<&str>,
        _extra_body: Option<&Value>,
    ) -> BoxStream<'static, Result<StreamChunk, AgentError>> {
        Box::pin(futures::stream::empty())
    }
}

pub(super) fn clear_all_caches() {
    PROVIDER_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    PREFILL_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    PROMPT_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    AGENT_CONFIG_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

pub(super) fn sample_agent_result(system_prompt: &str) -> AgentResult {
    AgentResult {
        messages: vec![
            Message::system(system_prompt),
            Message::user("hi"),
            Message::assistant("hello"),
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

fn next_dummy(builds: &AtomicUsize) -> Arc<dyn LlmProvider> {
    Arc::new(DummyProvider(builds.fetch_add(1, Ordering::SeqCst)))
}

fn sample_provider_cfg(key: &str) -> LlmProviderConfig {
    LlmProviderConfig {
        api_key: Some(key.into()),
        base_url: Some("http://127.0.0.1:9001/v1".into()),
        request_timeout_seconds: Some(30.0),
        ..Default::default()
    }
}

fn provider_input<'a>(
    cfg: &'a GatewayConfig,
    provider: &'a str,
    model: &'a str,
    pcfg: Option<&'a LlmProviderConfig>,
    oauth: Option<OAuthTokenLookup<'a>>,
) -> ProviderCacheInput<'a> {
    ProviderCacheInput::new(cfg, model, provider, provider, model, pcfg, oauth)
}

#[test]
fn path_stamp_and_sha256_cover_edge_cases() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("absent.json");
    let missing_stamp = PathStamp::capture(&missing);
    assert_eq!(missing_stamp, PathStamp::Missing);
    assert!(!missing_stamp.is_racy(SystemTime::now()));
    assert!(!missing_stamp.is_recently_modified(SystemTime::now(), Duration::from_secs(60)));
    assert!(sha256_file_bytes(&missing).is_none());

    let file = tmp.path().join("present.json");
    std::fs::write(&file, "{}").expect("write file");
    let present = PathStamp::capture(&file);
    let now = SystemTime::now();
    assert!(present.is_racy(now));
    assert!(present.is_recently_modified(now, Duration::from_secs(60)));
    assert!(!present.is_racy(now + Duration::from_secs(10)));
    assert!(!present.is_recently_modified(now + Duration::from_secs(120), Duration::from_secs(60)));
    assert!(present.is_racy(now - Duration::from_secs(5)));
    assert!(sha256_file_bytes(&file).is_some());

    let no_mtime = PathStamp::Present {
        len: 2,
        modified: None,
        created: None,
        #[cfg(unix)]
        unix_id: (0, 0, 0, 0),
    };
    assert!(no_mtime.is_racy(now));
}

#[test]
fn zdr_env_parser_covers_allow_require_and_non_unicode() {
    assert!(!zdr_env_result_required(Err(
        std::env::VarError::NotPresent
    )));
    assert!(zdr_env_result_required(Err(
        std::env::VarError::NotUnicode(OsString::new())
    )));
    for allow in ["", "allow", "false", "0", "off"] {
        assert!(!zdr_env_result_required(Ok(allow.into())));
    }
    for req in ["1", "true", "require", "unknown"] {
        assert!(zdr_env_result_required(Ok(req.into())));
    }
}

#[test]
fn provider_cache_reuses_and_rotates_static_credentials() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("policy.json");
    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let mut pcfg = sample_provider_cfg("token-alpha-1");
    let (t0, settled) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));

    #[cfg(windows)]
    {
        *super::MANAGED_POLICY_PATH_CACHE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
            Some(OsString::from("Z:")),
            std::path::PathBuf::from("Z:\\stale"),
        ));
    }
    let input = provider_input(&cfg, "openai", "openai:m1", Some(&pcfg), None);
    let p1 = get_or_build_provider(&input, || next_dummy(&builds));
    let p2 = get_or_build_provider(&input, || next_dummy(&builds));
    assert!(Arc::ptr_eq(&p1, &p2));
    let bypass = get_or_build_provider_at(&input, None, t0, settled, || next_dummy(&builds));
    assert!(!Arc::ptr_eq(&p1, &bypass));

    pcfg.api_key = Some("token-beta-2".into());
    let rotated = provider_input(&cfg, "openai", "openai:m1", Some(&pcfg), None);
    let p3 = get_or_build_provider_at(&rotated, Some(&policy_path), t0, settled, || {
        next_dummy(&builds)
    });
    assert!(!Arc::ptr_eq(&p1, &p3));
}

#[test]
fn provider_cache_tracks_oauth_token_refresh() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("policy.json");
    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let no_key_cfg = LlmProviderConfig::default();
    let token_slot = std::sync::Mutex::new("oauth-v1".to_string());
    let resolver = |_: &str| Some(token_slot.lock().unwrap().clone());
    let oauth_in = provider_input(
        &cfg,
        "openai",
        "openai:m1",
        Some(&no_key_cfg),
        Some(&resolver),
    );
    let _no_key_env = EnvGuard::remove("OPENAI_API_KEY");
    let (t0, settled) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));

    let oa1 = get_or_build_provider_at(&oauth_in, Some(&policy_path), t0, settled, || {
        next_dummy(&builds)
    });
    let oa2 = get_or_build_provider_at(&oauth_in, Some(&policy_path), t0, settled, || {
        next_dummy(&builds)
    });
    assert!(Arc::ptr_eq(&oa1, &oa2));

    *token_slot.lock().unwrap() = "oauth-v2".to_string();
    let oa3 = get_or_build_provider_at(&oauth_in, Some(&policy_path), t0, settled, || {
        next_dummy(&builds)
    });
    assert!(!Arc::ptr_eq(&oa1, &oa3));
}

#[test]
fn provider_cache_handles_provider_variants_and_cloud_policies() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("policy.json");
    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let pcfg = sample_provider_cfg("token-beta-2");
    let (t0, settled) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));
    let _no_key_env = EnvGuard::remove("OPENAI_API_KEY");

    let cases = [
        provider_input(&cfg, "openai", "openai:m1", None, None),
        provider_input(&cfg, "bedrock", "bedrock:b1", None, None),
        provider_input(&cfg, "vertex", "vertex:v1", None, None),
        ProviderCacheInput {
            raw_model: "openai:m1",
            provider_name: "openai",
            runtime_provider: "openai",
            model_name: "m1",
            provider_config: Some(&pcfg),
            cloud_policy_from_config: Ok(CloudEscalationPolicy::Never),
            oauth_token_resolver: None,
        },
        ProviderCacheInput {
            raw_model: "openai:m1",
            provider_name: "openai",
            runtime_provider: "openai",
            model_name: "m1",
            provider_config: Some(&pcfg),
            cloud_policy_from_config: Err("bad".into()),
            oauth_token_resolver: None,
        },
    ];
    for input in cases {
        let _ = get_or_build_provider_at(&input, Some(&policy_path), t0, settled, || {
            next_dummy(&builds)
        });
    }
    assert_eq!(builds.load(Ordering::SeqCst), 5);
}

#[test]
fn provider_cache_enforces_managed_policy_racy_and_ttl() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("policy.json");
    std::fs::write(&policy_path, "{}").expect("write policy");
    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let pcfg = sample_provider_cfg("token-pol-1");
    let base = provider_input(&cfg, "openai", "openai:m1", Some(&pcfg), None);
    let (t0, now_wall) = (Instant::now(), SystemTime::now());
    let settled = now_wall + Duration::from_secs(60);

    let r1 = get_or_build_provider_at(&base, Some(&policy_path), t0, now_wall, || {
        next_dummy(&builds)
    });
    let r2 = get_or_build_provider_at(&base, Some(&policy_path), t0, now_wall, || {
        next_dummy(&builds)
    });
    assert!(!Arc::ptr_eq(&r1, &r2));

    let p1 = get_or_build_provider_at(&base, Some(&policy_path), t0, settled, || {
        next_dummy(&builds)
    });
    let p2 = get_or_build_provider_at(
        &base,
        Some(&policy_path),
        t0 + Duration::from_secs(1),
        settled,
        || next_dummy(&builds),
    );
    assert!(Arc::ptr_eq(&p1, &p2));
    let p3 = get_or_build_provider_at(
        &base,
        Some(&policy_path),
        t0 + MANAGED_POLICY_TTL + Duration::from_secs(1),
        settled,
        || next_dummy(&builds),
    );
    assert!(!Arc::ptr_eq(&p1, &p3));
}

#[test]
fn provider_cache_bounds_lru_entries() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("policy.json");
    std::fs::write(&policy_path, "{}").expect("write policy");
    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let pcfg = sample_provider_cfg("token-pol-1");
    let (t0, settled) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));

    for i in 0..(MAX_PROVIDER_CACHE_ENTRIES + 3) {
        let model = format!("openai:lru-{i}");
        let m_in = provider_input(&cfg, "openai", &model, Some(&pcfg), None);
        let _ = get_or_build_provider_at(&m_in, Some(&policy_path), t0, settled, || {
            next_dummy(&builds)
        });
    }
    assert_eq!(
        PROVIDER_CACHE.lock().unwrap().len(),
        MAX_PROVIDER_CACHE_ENTRIES
    );
}

#[test]
fn provider_cache_converges_when_filled_concurrently() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("missing-policy.json");
    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let pcfg = sample_provider_cfg("token-race-1");
    let input = provider_input(&cfg, "openai", "openai:race-m1", Some(&pcfg), None);
    let (t0, settled) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));
    let mut raced_winner: Option<Arc<dyn LlmProvider>> = None;

    let outer = get_or_build_provider_at(&input, Some(&policy_path), t0, settled, || {
        let inner = get_or_build_provider_at(&input, Some(&policy_path), t0, settled, || {
            next_dummy(&builds)
        });
        raced_winner = Some(Arc::clone(&inner));
        next_dummy(&builds)
    });
    let winner = raced_winner.expect("inner fill");
    assert!(Arc::ptr_eq(&outer, &winner));
    let follow_up = get_or_build_provider_at(&input, Some(&policy_path), t0, settled, || {
        next_dummy(&builds)
    });
    assert!(Arc::ptr_eq(&follow_up, &winner));
}

#[cfg(windows)]
fn create_dir_link(link: &Path, target: &Path) {
    let out = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("run mklink /J");
    assert!(out.status.success(), "mklink /J failed: {out:?}");
}

#[cfg(unix)]
fn create_dir_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create symlink");
}

#[test]
fn provider_cache_enforces_missing_policy_ttl_racy_parent_and_errors() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let absent = tmp.path().join("absent-policy.json");
    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let pcfg = sample_provider_cfg("token-absent-1");
    let base = provider_input(&cfg, "openai", "openai:m1", Some(&pcfg), None);
    let (t0, now_wall) = (Instant::now(), SystemTime::now());
    let settled = now_wall + Duration::from_secs(60);

    let r1 = get_or_build_provider_at(&base, Some(&absent), t0, now_wall, || next_dummy(&builds));
    let r2 = get_or_build_provider_at(&base, Some(&absent), t0, now_wall, || next_dummy(&builds));
    assert!(!Arc::ptr_eq(&r1, &r2));

    let s1 = get_or_build_provider_at(&base, Some(&absent), t0, settled, || next_dummy(&builds));
    let s2 = get_or_build_provider_at(
        &base,
        Some(&absent),
        t0 + Duration::from_secs(1),
        settled,
        || next_dummy(&builds),
    );
    assert!(Arc::ptr_eq(&s1, &s2));
    let s3 = get_or_build_provider_at(
        &base,
        Some(&absent),
        t0 + MANAGED_POLICY_TTL + Duration::from_secs(1),
        settled,
        || next_dummy(&builds),
    );
    assert!(!Arc::ptr_eq(&s1, &s3));

    assert!(
        capture_managed_policy_stamp(Some(&tmp.path().join("bad\0policy.json")), settled).is_none()
    );
    assert!(
        capture_managed_policy_stamp(Some(Path::new("missing-bare-policy.json")), settled)
            .is_some()
    );
}

#[test]
fn provider_cache_bypasses_symlink_and_junction_managed_policy() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    clear_all_caches();
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = tmp.path().join("real-policy-dir");
    std::fs::create_dir_all(&target).expect("mkdir target");
    let link = tmp.path().join("linked-policy-dir");
    create_dir_link(&link, &target);

    let builds = AtomicUsize::new(0);
    let cfg = GatewayConfig::default();
    let pcfg = sample_provider_cfg("token-link-1");
    let base = provider_input(&cfg, "openai", "openai:m1", Some(&pcfg), None);
    let (t0, settled) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));

    let via_parent = link.join("policy.json");
    assert!(capture_managed_policy_stamp(Some(&via_parent), settled).is_none());
    assert!(capture_managed_policy_stamp(Some(&link), settled).is_none());
    let l1 = get_or_build_provider_at(&base, Some(&via_parent), t0, settled, || {
        next_dummy(&builds)
    });
    let l2 = get_or_build_provider_at(&base, Some(&via_parent), t0, settled, || {
        next_dummy(&builds)
    });
    assert!(!Arc::ptr_eq(&l1, &l2));

    std::fs::remove_dir(&target).expect("remove target to create dangling link");
    assert!(capture_managed_policy_stamp(Some(&via_parent), settled).is_none());
    assert!(capture_managed_policy_stamp(Some(&link), settled).is_none());
    let _ = std::fs::remove_dir(&link);
    let _ = std::fs::remove_file(&link);
}
