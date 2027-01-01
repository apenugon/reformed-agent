// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Shared invalidation-safe caches for per-message gateway agent construction.
//!
//! Eliminates repeated `LlmProvider` / TLS client construction, prefill JSON
//! disk reads, and SQLite `sessions.db` header-unchanged system-prompt queries
//! across HTTP, WebSocket, and messaging gateway turns without serving stale
//! credentials, policies, prefill files, or persisted prompts.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use hermes_config::managed_policy::default_managed_policy_path;
use hermes_config::{GatewayConfig, LlmProviderConfig};
use hermes_core::LlmProvider;
use sha2::{Digest, Sha256};

use crate::bedrock::resolve_bedrock_region;
use crate::local_policy::CloudEscalationPolicy;
use crate::provider_profiles::{
    is_minimax_china, provider_base_url_from_env, resolve_provider_api_key_with_env_source,
};
use crate::vertex::VERTEX_PROVIDER_ID;

mod content_caches;
#[cfg(test)]
mod content_caches_tests;
#[cfg(test)]
mod tests;

pub use content_caches::{
    get_or_build_agent_config_template, hydrate_chat_system_prompt_cached,
    load_prefill_messages_cached,
};

pub(crate) const RACY_MTIME_WINDOW: Duration = Duration::from_secs(2);
const MANAGED_POLICY_TTL: Duration = Duration::from_secs(5);
const MAX_PROVIDER_CACHE_ENTRIES: usize = 16;

const PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

const VERTEX_ENV_VARS: &[&str] = &[
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_APPLICATION_CREDENTIALS",
];

/// Cross-platform filesystem metadata fingerprint for cache invalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathStamp {
    Missing,
    Present {
        len: u64,
        modified: Option<SystemTime>,
        created: Option<SystemTime>,
        #[cfg(unix)]
        unix_id: (u64, u64, i64, i64),
    },
}

impl PathStamp {
    pub(crate) fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let unix_id = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
        };
        Self::Present {
            len: meta.len(),
            modified: meta.modified().ok(),
            created: meta.created().ok(),
            #[cfg(unix)]
            unix_id,
        }
    }

    pub(crate) fn capture(path: &Path) -> Self {
        let Ok(meta) = std::fs::metadata(path) else {
            return Self::Missing;
        };
        Self::from_metadata(&meta)
    }

    pub(crate) fn is_racy(&self, now: SystemTime) -> bool {
        matches!(
            self,
            Self::Present { modified, .. }
                if modified.is_none_or(|m| now.duration_since(m).map_or(true, |age| age < RACY_MTIME_WINDOW))
        )
    }

    pub(crate) fn is_recently_modified(&self, now: SystemTime, window: Duration) -> bool {
        matches!(
            self,
            Self::Present { modified: Some(m), .. }
                if now.duration_since(*m).map_or(true, |age| age < window)
        )
    }
}

pub(crate) fn sha256_file_bytes(path: &Path) -> Option<[u8; 32]> {
    let bytes = std::fs::read(path).ok()?;
    Some(Sha256::digest(&bytes).into())
}

pub(crate) fn hash_env_var(hasher: &mut Sha256, key: &str) {
    hasher.update((key.len() as u64).to_le_bytes());
    hasher.update(key.as_bytes());
    match std::env::var_os(key) {
        Some(value) => {
            let raw = value.as_encoded_bytes();
            hasher.update([1u8]);
            hasher.update((raw.len() as u64).to_le_bytes());
            hasher.update(raw);
        }
        None => hasher.update([0u8]),
    }
}

fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub(super) fn promote_front<T>(entries: &mut VecDeque<T>, idx: usize) {
    for i in (0..idx).rev() {
        entries.swap(i, i + 1);
    }
}

pub(super) fn push_bounded_lru<T>(entries: &mut VecDeque<T>, entry: T, max_entries: usize) {
    entries.push_front(entry);
    while entries.len() > max_entries {
        entries.pop_back();
    }
}

/// Callback resolving an OAuth bearer token for a provider name.
pub type OAuthTokenLookup<'a> = &'a (dyn Fn(&str) -> Option<String> + Sync);

/// Effective inputs determining an [`LlmProvider`] instance.
pub struct ProviderCacheInput<'a> {
    pub raw_model: &'a str,
    pub provider_name: &'a str,
    pub runtime_provider: &'a str,
    pub model_name: &'a str,
    pub provider_config: Option<&'a LlmProviderConfig>,
    pub cloud_policy_from_config: Result<CloudEscalationPolicy, String>,
    pub oauth_token_resolver: Option<OAuthTokenLookup<'a>>,
}

impl<'a> ProviderCacheInput<'a> {
    pub fn new(
        config: &'a GatewayConfig,
        raw_model: &'a str,
        provider_name: &'a str,
        runtime_provider: &'a str,
        model_name: &'a str,
        provider_config: Option<&'a LlmProviderConfig>,
        oauth_token_resolver: Option<OAuthTokenLookup<'a>>,
    ) -> Self {
        Self {
            raw_model,
            provider_name,
            runtime_provider,
            model_name,
            provider_config,
            cloud_policy_from_config: CloudEscalationPolicy::from_config(config),
            oauth_token_resolver,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProviderCacheKey {
    raw_model: String,
    provider_name: String,
    runtime_provider: String,
    model_name: String,
    effective_base_url: Option<String>,
    timeout_bits: Option<u64>,
    cloud_policy_state: Result<bool, String>,
    effective_cloud_never: bool,
    zdr_env_required: bool,
    has_oauth_resolver: bool,
    credential_digest: [u8; 32],
    env_transport_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ManagedNodeStamp {
    Missing,
    Present {
        stamp: PathStamp,
        #[cfg(unix)]
        owner_mode: (u32, u32, u32),
        #[cfg(windows)]
        file_attributes: u32,
    },
}

struct CachedProviderEntry {
    key: ProviderCacheKey,
    managed_stamp: (ManagedNodeStamp, Option<ManagedNodeStamp>),
    cached_at: Instant,
    provider: Arc<dyn LlmProvider>,
}

static PROVIDER_CACHE: Mutex<VecDeque<CachedProviderEntry>> = Mutex::new(VecDeque::new());

#[cfg(windows)]
static MANAGED_POLICY_PATH_CACHE: RwLock<Option<(Option<std::ffi::OsString>, PathBuf)>> =
    RwLock::new(None);

fn cached_default_managed_policy_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let drive = std::env::var_os("SystemDrive");
        {
            let guard = MANAGED_POLICY_PATH_CACHE
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((cached_drive, path)) = guard.as_ref() {
                if *cached_drive == drive {
                    return Some(path.clone());
                }
            }
        }
        let path = default_managed_policy_path().ok()?;
        let mut guard = MANAGED_POLICY_PATH_CACHE
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some((drive, path.clone()));
        Some(path)
    }
    #[cfg(not(windows))]
    {
        default_managed_policy_path().ok()
    }
}

fn zdr_env_result_required(result: Result<String, std::env::VarError>) -> bool {
    match result {
        Ok(raw) => {
            let trimmed = raw.trim();
            !(trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("allow")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed == "0"
                || trimmed.eq_ignore_ascii_case("off"))
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(std::env::VarError::NotUnicode(_)) => true,
    }
}

fn zdr_env_required() -> bool {
    zdr_env_result_required(std::env::var("HERMES_REQUIRE_ZDR"))
}

fn compute_credential_digest(input: &ProviderCacheInput<'_>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let skip = matches!(input.runtime_provider, "moa" | VERTEX_PROVIDER_ID)
        || input.cloud_policy_from_config.is_err();
    if skip {
        hasher.update([0u8]);
        return hasher.finalize().into();
    }
    let resolved = resolve_provider_api_key_with_env_source(
        &[input.provider_name, input.runtime_provider],
        input.provider_config.and_then(|c| c.api_key.as_deref()),
        input
            .provider_config
            .and_then(|c| c.api_key_env_source.as_deref()),
        input.provider_config.and_then(|c| c.api_key_env.as_deref()),
        |name| {
            input
                .oauth_token_resolver
                .and_then(|resolver| resolver(name))
        },
    );
    match resolved {
        Some((api_key, from_oauth)) => {
            hasher.update([1u8, u8::from(from_oauth)]);
            hash_bytes(&mut hasher, api_key.as_bytes());
        }
        None => hasher.update([2u8]),
    }
    hasher.finalize().into()
}

fn compute_transport_env_digest(runtime_provider: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for key in PROXY_ENV_VARS {
        hash_env_var(&mut hasher, key);
    }
    if runtime_provider == "bedrock" {
        hash_bytes(&mut hasher, resolve_bedrock_region().as_bytes());
    } else if runtime_provider == VERTEX_PROVIDER_ID {
        for key in VERTEX_ENV_VARS {
            hash_env_var(&mut hasher, key);
        }
    }
    hasher.finalize().into()
}

fn build_provider_cache_key(input: &ProviderCacheInput<'_>) -> ProviderCacheKey {
    let effective_base_url = input
        .provider_config
        .and_then(|c| c.base_url.clone())
        .or_else(|| provider_base_url_from_env(input.provider_name))
        .or_else(|| {
            (!is_minimax_china(input.provider_name))
                .then(|| provider_base_url_from_env(input.runtime_provider))
                .flatten()
        });
    let timeout_bits = input
        .provider_config
        .and_then(|c| c.request_timeout_seconds)
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(f64::to_bits);
    let cloud_policy_state = input
        .cloud_policy_from_config
        .clone()
        .map(|policy| !policy.is_never());
    ProviderCacheKey {
        raw_model: input.raw_model.to_string(),
        provider_name: input.provider_name.to_string(),
        runtime_provider: input.runtime_provider.to_string(),
        model_name: input.model_name.to_string(),
        effective_base_url,
        timeout_bits,
        cloud_policy_state,
        effective_cloud_never: CloudEscalationPolicy::from_env().is_never(),
        zdr_env_required: zdr_env_required(),
        has_oauth_resolver: input.oauth_token_resolver.is_some(),
        credential_digest: compute_credential_digest(input),
        env_transport_digest: compute_transport_env_digest(input.runtime_provider),
    }
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_ATTR: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & REPARSE_ATTR) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn capture_managed_node_stamp(path: &Path, wall_now: SystemTime) -> Option<ManagedNodeStamp> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Some(ManagedNodeStamp::Missing);
        }
        Err(_) => return None,
    };
    if is_symlink_or_reparse(&meta) {
        return None;
    }
    let stamp = PathStamp::from_metadata(&meta);
    if stamp.is_racy(wall_now) {
        return None;
    }
    #[cfg(unix)]
    let owner_mode = {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.gid(), meta.mode())
    };
    #[cfg(windows)]
    let file_attributes = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    };
    Some(ManagedNodeStamp::Present {
        stamp,
        #[cfg(unix)]
        owner_mode,
        #[cfg(windows)]
        file_attributes,
    })
}

fn capture_managed_policy_stamp(
    policy_path: Option<&Path>,
    wall_now: SystemTime,
) -> Option<(ManagedNodeStamp, Option<ManagedNodeStamp>)> {
    let path = policy_path?;
    let file_stamp = capture_managed_node_stamp(path, wall_now)?;
    let dir_stamp = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => Some(capture_managed_node_stamp(parent, wall_now)?),
        None => None,
    };
    Some((file_stamp, dir_stamp))
}

fn lookup_provider_locked(
    cache: &mut VecDeque<CachedProviderEntry>,
    key: &ProviderCacheKey,
    managed_stamp: &(ManagedNodeStamp, Option<ManagedNodeStamp>),
    now: Instant,
) -> Option<Arc<dyn LlmProvider>> {
    let idx = cache.iter().position(|entry| {
        entry.key == *key
            && entry.managed_stamp == *managed_stamp
            && now.saturating_duration_since(entry.cached_at) < MANAGED_POLICY_TTL
    })?;
    promote_front(cache, idx);
    Some(Arc::clone(&cache[0].provider))
}

fn get_or_build_provider_at(
    input: &ProviderCacheInput<'_>,
    policy_path: Option<&Path>,
    now: Instant,
    wall_now: SystemTime,
    build_fn: impl FnOnce() -> Arc<dyn LlmProvider>,
) -> Arc<dyn LlmProvider> {
    let Some(managed_stamp) = capture_managed_policy_stamp(policy_path, wall_now) else {
        return build_fn();
    };
    let key = build_provider_cache_key(input);
    {
        let mut cache = PROVIDER_CACHE
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = lookup_provider_locked(&mut cache, &key, &managed_stamp, now) {
            return existing;
        }
    }
    let provider = build_fn();
    let mut cache = PROVIDER_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(existing) = lookup_provider_locked(&mut cache, &key, &managed_stamp, now) {
        return existing;
    }
    cache.retain(|entry| entry.key != key);
    push_bounded_lru(
        &mut cache,
        CachedProviderEntry {
            key,
            managed_stamp,
            cached_at: now,
            provider: Arc::clone(&provider),
        },
        MAX_PROVIDER_CACHE_ENTRIES,
    );
    provider
}

/// Return a cached [`LlmProvider`] for `input` or build and cache a fresh one.
pub fn get_or_build_provider(
    input: &ProviderCacheInput<'_>,
    build_fn: impl FnOnce() -> Arc<dyn LlmProvider>,
) -> Arc<dyn LlmProvider> {
    let policy_path = cached_default_managed_policy_path();
    get_or_build_provider_at(
        input,
        policy_path.as_deref(),
        Instant::now(),
        SystemTime::now(),
        build_fn,
    )
}
