// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Bounded invalidation-safe caches for prefill files, SQLite chat prompts,
//! and base `AgentConfig` templates during gateway agent construction.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use hermes_config::GatewayConfig;
use hermes_core::Message;
use sha2::{Digest, Sha256};

use super::{hash_env_var, promote_front, push_bounded_lru, sha256_file_bytes, PathStamp};
use crate::agent_loop::{AgentConfig, AgentLoop};

pub(super) const MAX_PREFILL_CACHE_ENTRIES: usize = 8;
const MAX_PROMPT_CACHE_ENTRIES: usize = 32;
const MAX_AGENT_CONFIG_CACHE_ENTRIES: usize = 8;

const AGENT_CONFIG_ENV_VARS: &[&str] = &[
    "HERMES_SKIP_MEMORY",
    "HERMES_SKIP_CONTEXT_FILES",
    "HERMES_PREFILL_MESSAGES_FILE",
    "HERMES_MAX_TOKENS",
    "HERMES_FALLBACK_MODELS",
    "HERMES_FALLBACK_MODEL",
    "HERMES_HOME",
    "REFORMED_AGENT_HOME",
    "HERMES_AGENT_ULTRA_HOME",
    "HOME",
    "USERPROFILE",
];

// ---------------------------------------------------------------------------
// Prefill Messages Cache (bounded LRU, (path, stamp) + 2 s racy SHA-256)
// ---------------------------------------------------------------------------

pub(super) struct CachedPrefillEntry {
    path: PathBuf,
    stamp: PathStamp,
    digest: Option<[u8; 32]>,
    messages: Arc<Vec<Message>>,
}

pub(super) static PREFILL_CACHE: Mutex<VecDeque<CachedPrefillEntry>> = Mutex::new(VecDeque::new());

pub(super) fn load_prefill_messages_file_cached_at(
    path: &Path,
    wall_now: SystemTime,
) -> Vec<Message> {
    let stamp = PathStamp::capture(path);
    if stamp == PathStamp::Missing {
        return hermes_config::load_prefill_messages_file(path);
    }
    let racy = stamp.is_racy(wall_now);
    let digest = if racy {
        let Some(hash) = sha256_file_bytes(path) else {
            return hermes_config::load_prefill_messages_file(path);
        };
        Some(hash)
    } else {
        None
    };
    {
        let mut cache = PREFILL_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(idx) = cache.iter().position(|entry| {
            entry.path == path
                && entry.stamp == stamp
                && (!racy || (digest.is_some() && entry.digest == digest))
        }) {
            promote_front(&mut cache, idx);
            return (*cache[0].messages).clone();
        }
    }
    let messages = hermes_config::load_prefill_messages_file(path);
    let mut cache = PREFILL_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    cache.retain(|entry| entry.path != path);
    push_bounded_lru(
        &mut cache,
        CachedPrefillEntry {
            path: path.to_path_buf(),
            stamp,
            digest,
            messages: Arc::new(messages.clone()),
        },
        MAX_PREFILL_CACHE_ENTRIES,
    );
    messages
}

/// Load configured prefill messages using a metadata + racy-SHA-256 cache.
pub fn load_prefill_messages_cached(config: &GatewayConfig) -> Vec<Message> {
    let Some(path) = hermes_config::resolve_prefill_messages_path(config) else {
        return Vec::new();
    };
    load_prefill_messages_file_cached_at(&path, SystemTime::now())
}

// ---------------------------------------------------------------------------
// SQLite Rollback-Header Chat System Prompt Cache (bounded LRU)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SqliteRollbackStamp {
    file_stamp: PathStamp,
    change_counter: [u8; 4],
    schema_cookie: [u8; 4],
    version_valid_for: [u8; 4],
}

impl SqliteRollbackStamp {
    pub(super) fn capture(hermes_home: &Path) -> Option<Self> {
        let db_path = hermes_home.join("sessions.db");
        if hermes_home.join("sessions.db-wal").exists()
            || hermes_home.join("sessions.db-journal").exists()
        {
            return None;
        }
        let file_stamp = PathStamp::capture(&db_path);
        let mut file = File::open(&db_path).ok()?;
        let mut header = [0u8; 100];
        file.read_exact(&mut header).ok()?;
        if &header[0..16] != b"SQLite format 3\0" || header[18] != 1 || header[19] != 1 {
            return None;
        }
        Some(Self {
            file_stamp,
            change_counter: [header[24], header[25], header[26], header[27]],
            schema_cookie: [header[40], header[41], header[42], header[43]],
            version_valid_for: [header[92], header[93], header[94], header[95]],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PromptCacheKey {
    home: PathBuf,
    session_id: String,
    conversation: String,
    model: String,
    personality: Option<String>,
}

pub(super) struct CachedPromptEntry {
    key: PromptCacheKey,
    stamp: SqliteRollbackStamp,
    stored_system_prompt: Option<String>,
    legacy_inline_prompt: Option<String>,
}

pub(super) static PROMPT_CACHE: Mutex<VecDeque<CachedPromptEntry>> = Mutex::new(VecDeque::new());

fn lookup_cached_prompt(
    key: &PromptCacheKey,
    stamp: &SqliteRollbackStamp,
) -> Option<(Option<String>, Option<String>)> {
    let mut cache = PROMPT_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let idx = cache
        .iter()
        .position(|entry| entry.key == *key && entry.stamp == *stamp)?;
    promote_front(&mut cache, idx);
    Some((
        cache[0].stored_system_prompt.clone(),
        cache[0].legacy_inline_prompt.clone(),
    ))
}

fn store_cached_prompt(
    key: PromptCacheKey,
    stamp: SqliteRollbackStamp,
    agent_config: &AgentConfig,
) {
    let mut cache = PROMPT_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    cache.retain(|entry| entry.key != key);
    push_bounded_lru(
        &mut cache,
        CachedPromptEntry {
            key,
            stamp,
            stored_system_prompt: agent_config.stored_system_prompt.clone(),
            legacy_inline_prompt: agent_config.legacy_inline_prompt.clone(),
        },
        MAX_PROMPT_CACHE_ENTRIES,
    );
}

/// Hydrate a chat's persisted system prompt, reusing cached results only when
/// `sessions.db` is in rollback-journal mode with an unchanged SQLite header.
pub fn hydrate_chat_system_prompt_cached(
    agent_config: &mut AgentConfig,
    hermes_home: &Path,
    conversation: &str,
) {
    agent_config.stored_system_prompt = None;
    agent_config.legacy_inline_prompt = None;
    let Some(session_id) = agent_config
        .session_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
    else {
        return;
    };
    let key = PromptCacheKey {
        home: hermes_home.to_path_buf(),
        session_id: session_id.to_string(),
        conversation: conversation.to_string(),
        model: agent_config.model.clone(),
        personality: agent_config.personality.clone(),
    };
    if let Some((stored, legacy)) = SqliteRollbackStamp::capture(hermes_home)
        .and_then(|stamp| lookup_cached_prompt(&key, &stamp))
    {
        agent_config.stored_system_prompt = stored;
        agent_config.legacy_inline_prompt = legacy;
        return;
    }
    if AgentLoop::hydrate_chat_system_prompt(agent_config, hermes_home, Some(conversation)).is_ok()
    {
        if let Some(post_stamp) = SqliteRollbackStamp::capture(hermes_home) {
            store_cached_prompt(key, post_stamp, agent_config);
        }
    }
}

// ---------------------------------------------------------------------------
// Base AgentConfig Template Cache (for callers delegating to app-runtime)
// ---------------------------------------------------------------------------

pub(super) struct CachedAgentConfigEntry {
    config: GatewayConfig,
    model: String,
    env_digest: [u8; 32],
    memory_disabled_stamp: PathStamp,
    prefill_path: Option<PathBuf>,
    prefill_stamp: PathStamp,
    prefill_digest: Option<[u8; 32]>,
    agent_config: AgentConfig,
}

pub(super) static AGENT_CONFIG_CACHE: Mutex<VecDeque<CachedAgentConfigEntry>> =
    Mutex::new(VecDeque::new());

fn agent_config_env_digest() -> [u8; 32] {
    let mut hasher = Sha256::new();
    for key in AGENT_CONFIG_ENV_VARS {
        hash_env_var(&mut hasher, key);
    }
    hasher.finalize().into()
}

fn memory_disabled_stamp(config: &GatewayConfig) -> PathStamp {
    let home = config
        .home_dir
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(hermes_config::hermes_home);
    PathStamp::capture(&home.join(".memory_disabled"))
}

fn capture_prefill_watch(
    config: &GatewayConfig,
    wall_now: SystemTime,
) -> (Option<PathBuf>, PathStamp, Option<[u8; 32]>, bool) {
    let Some(path) = hermes_config::resolve_prefill_messages_path(config) else {
        return (None, PathStamp::Missing, None, false);
    };
    let stamp = PathStamp::capture(&path);
    let racy = stamp.is_racy(wall_now);
    let digest = racy.then(|| sha256_file_bytes(&path)).flatten();
    (Some(path), stamp, digest, racy)
}

struct AgentConfigProbe {
    env_digest: [u8; 32],
    memory_disabled_stamp: PathStamp,
    prefill_path: Option<PathBuf>,
    prefill_stamp: PathStamp,
    prefill_digest: Option<[u8; 32]>,
    racy: bool,
}

impl AgentConfigProbe {
    fn capture(config: &GatewayConfig, wall_now: SystemTime) -> Self {
        let (prefill_path, prefill_stamp, prefill_digest, racy) =
            capture_prefill_watch(config, wall_now);
        Self {
            env_digest: agent_config_env_digest(),
            memory_disabled_stamp: memory_disabled_stamp(config),
            prefill_path,
            prefill_stamp,
            prefill_digest,
            racy,
        }
    }

    fn should_bypass(&self) -> bool {
        self.prefill_path.is_some()
            && (self.prefill_stamp == PathStamp::Missing
                || (self.racy && self.prefill_digest.is_none()))
    }

    fn matches(&self, entry: &CachedAgentConfigEntry, config: &GatewayConfig, model: &str) -> bool {
        entry.model == model
            && entry.env_digest == self.env_digest
            && entry.memory_disabled_stamp == self.memory_disabled_stamp
            && entry.prefill_path == self.prefill_path
            && entry.prefill_stamp == self.prefill_stamp
            && (!self.racy
                || (self.prefill_digest.is_some() && entry.prefill_digest == self.prefill_digest))
            && entry.config == *config
    }
}

pub(super) fn get_or_build_agent_config_template_at(
    config: &GatewayConfig,
    model: &str,
    wall_now: SystemTime,
    build_fn: impl FnOnce() -> AgentConfig,
) -> AgentConfig {
    let probe = AgentConfigProbe::capture(config, wall_now);
    if probe.should_bypass() {
        return build_fn();
    }
    {
        let mut cache = AGENT_CONFIG_CACHE
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(idx) = cache
            .iter()
            .position(|entry| probe.matches(entry, config, model))
        {
            promote_front(&mut cache, idx);
            return cache[0].agent_config.clone();
        }
    }
    let built = build_fn();
    let mut cache = AGENT_CONFIG_CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    cache.retain(|entry| !(entry.model == model && entry.config == *config));
    push_bounded_lru(
        &mut cache,
        CachedAgentConfigEntry {
            config: config.clone(),
            model: model.to_string(),
            env_digest: probe.env_digest,
            memory_disabled_stamp: probe.memory_disabled_stamp,
            prefill_path: probe.prefill_path,
            prefill_stamp: probe.prefill_stamp,
            prefill_digest: probe.prefill_digest,
            agent_config: built.clone(),
        },
        MAX_AGENT_CONFIG_CACHE_ENTRIES,
    );
    built
}

/// Return a cached base [`AgentConfig`] for `(config, model)` or build and cache it.
pub fn get_or_build_agent_config_template(
    config: &GatewayConfig,
    model: &str,
    build_fn: impl FnOnce() -> AgentConfig,
) -> AgentConfig {
    get_or_build_agent_config_template_at(config, model, SystemTime::now(), build_fn)
}
