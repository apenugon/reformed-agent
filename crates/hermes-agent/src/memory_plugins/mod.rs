// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Bundled memory provider plugins.
//!
//! Each module implements `MemoryProviderPlugin` for a specific external
//! memory backend. The built-in provider is always registered first.
//! External providers are additive and can run side-by-side.

#[cfg(test)]
mod account_home_tests;
pub mod byterover;
pub(crate) mod config_io;
pub(crate) use config_io::default_hermes_home;
#[cfg(test)]
pub(crate) use config_io::TEST_ENV_LOCK;
pub mod contextlattice;
#[cfg(test)]
mod discovery_cache_tests;
pub mod hindsight;
pub mod holographic;
pub mod honcho;
pub mod mem0;
pub mod openviking;
pub mod retaindb;
pub mod supermemory;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};

use crate::gateway_build_cache::{hash_env_var, sha256_file_bytes, PathStamp};
use crate::memory_manager::{MemoryManager, MemoryProviderPlugin};

const DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(5);
const RECENT_PATH_DIR_WINDOW: Duration = Duration::from_secs(60);
const FULL_WATCH_MAX_PATH_DIRS: usize = 8;

const DISCOVERY_ENV_VARS: &[&str] = &[
    "HERMES_MEMORY_PROVIDER_ORDER",
    "HERMES_HOME",
    "REFORMED_AGENT_HOME",
    "HERMES_AGENT_ULTRA_HOME",
    "HOME",
    "USERPROFILE",
    "HONCHO_API_KEY",
    "HONCHO_BASE_URL",
    "HERMES_HONCHO_HOST",
    "HERMES_PROFILE",
    "HERMES_ENABLE_CONTEXTLATTICE",
    "CONTEXTLATTICE_ORCHESTRATOR_URL",
    "MEMMCP_ORCHESTRATOR_URL",
    "HINDSIGHT_API_KEY",
    "HINDSIGHT_API_URL",
    "HINDSIGHT_MODE",
    "RETAINDB_API_KEY",
    "OPENVIKING_ENDPOINT",
    "PATH",
    "PATHEXT",
    "MEM0_API_KEY",
    "MEM0_HOST",
    "SUPERMEMORY_API_KEY",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundledPluginKind {
    Honcho,
    ContextLattice,
    Hindsight,
    RetainDb,
    OpenViking,
    ByteRover,
    Mem0,
    Supermemory,
    Holographic,
}

const ALL_BUNDLED_PLUGINS: [BundledPluginKind; 9] = [
    BundledPluginKind::Honcho,
    BundledPluginKind::ContextLattice,
    BundledPluginKind::Hindsight,
    BundledPluginKind::RetainDb,
    BundledPluginKind::OpenViking,
    BundledPluginKind::ByteRover,
    BundledPluginKind::Mem0,
    BundledPluginKind::Supermemory,
    BundledPluginKind::Holographic,
];

impl BundledPluginKind {
    fn build(self) -> Arc<dyn MemoryProviderPlugin> {
        match self {
            Self::Honcho => Arc::new(honcho::HonchoMemoryPlugin::new()),
            Self::ContextLattice => Arc::new(contextlattice::ContextLatticeMemoryPlugin::new()),
            Self::Hindsight => Arc::new(hindsight::HindsightPlugin::new()),
            Self::RetainDb => Arc::new(retaindb::RetainDbMemoryPlugin::new()),
            Self::OpenViking => Arc::new(openviking::OpenVikingMemoryPlugin::new()),
            Self::ByteRover => Arc::new(byterover::ByteRoverPlugin::new()),
            Self::Mem0 => Arc::new(mem0::Mem0MemoryPlugin::new()),
            Self::Supermemory => Arc::new(supermemory::SupermemoryMemoryPlugin::new()),
            Self::Holographic => Arc::new(holographic::HolographicMemoryPlugin::new()),
        }
    }
}

#[derive(Debug, Clone)]
struct WatchedFile {
    path: PathBuf,
    stamp: PathStamp,
    verify_content: bool,
    content_hash: Option<[u8; 32]>,
}

impl WatchedFile {
    fn capture_file(path: PathBuf, now: SystemTime) -> Self {
        let stamp = PathStamp::capture(&path);
        let content_hash = if stamp.is_racy(now) {
            sha256_file_bytes(&path)
        } else {
            None
        };
        Self {
            path,
            stamp,
            verify_content: true,
            content_hash,
        }
    }

    fn metadata_only(path: PathBuf, stamp: PathStamp) -> Self {
        Self {
            path,
            stamp,
            verify_content: false,
            content_hash: None,
        }
    }

    fn is_unverifiable_racy(&self, now: SystemTime) -> bool {
        self.verify_content && self.stamp.is_racy(now) && self.content_hash.is_none()
    }

    fn is_fresh(&self, now: SystemTime) -> bool {
        let current = PathStamp::capture(&self.path);
        if current != self.stamp {
            return false;
        }
        if self.verify_content && current.is_racy(now) {
            let Some(expected) = self.content_hash else {
                return false;
            };
            return sha256_file_bytes(&self.path) == Some(expected);
        }
        true
    }
}

fn dir_has_brv_entry(dir: &std::path::Path) -> bool {
    let mut candidate = dir.join("brv");
    if candidate.exists() {
        return true;
    }
    #[cfg(windows)]
    {
        let pathext = std::env::var("PATHEXT").unwrap_or_default();
        let mut name = String::with_capacity(16);
        for ext in pathext.split(';').map(str::trim).filter(|e| !e.is_empty()) {
            name.clear();
            name.push_str("brv");
            name.push_str(ext);
            candidate.set_file_name(&name);
            if candidate.exists() {
                return true;
            }
        }
    }
    false
}

struct DiscoveryCacheEntry {
    cached_at: Instant,
    env_digest: [u8; 32],
    kinds: Vec<BundledPluginKind>,
    has_byterover: bool,
    watched_files: Vec<WatchedFile>,
    watched_path_dirs: Vec<(PathBuf, PathStamp)>,
}

impl DiscoveryCacheEntry {
    fn is_fresh(&self, now: Instant, wall_now: SystemTime, ttl: Duration) -> bool {
        if now.saturating_duration_since(self.cached_at) >= ttl {
            return false;
        }
        if !self
            .watched_files
            .iter()
            .all(|file| file.is_fresh(wall_now))
        {
            return false;
        }
        self.watched_path_dirs.iter().all(|(dir, recorded)| {
            let current = PathStamp::capture(dir);
            current == *recorded
                && (!current.is_racy(wall_now) || self.has_byterover || !dir_has_brv_entry(dir))
        })
    }
}

static DISCOVERY_CACHE: RwLock<Option<DiscoveryCacheEntry>> = RwLock::new(None);

fn discovery_env_digest() -> [u8; 32] {
    let mut hasher = Sha256::new();
    for key in DISCOVERY_ENV_VARS {
        hash_env_var(&mut hasher, key);
    }
    #[cfg(test)]
    hash_env_var(&mut hasher, crate::account_files::TEST_PROFILE_HOME);
    hasher.finalize().into()
}

fn collect_home_config_watches(out: &mut Vec<WatchedFile>, now: SystemTime) {
    let home = config_io::default_hermes_home();
    let home_stamp = PathStamp::capture(&home);
    if home_stamp == PathStamp::Missing {
        out.push(WatchedFile::metadata_only(home, home_stamp));
        return;
    }
    let config_paths = [
        home.join("honcho.json"),
        home.join("hindsight").join("config.json"),
        home.join("openviking.json"),
        home.join("mem0.json"),
        home.join("supermemory.json"),
    ];
    let any_present =
        config_paths.iter().any(|path| path.exists()) || home.join("hindsight").exists();
    if !any_present && !home_stamp.is_racy(now) {
        out.push(WatchedFile::metadata_only(home, home_stamp));
        return;
    }
    for path in config_paths {
        out.push(WatchedFile::capture_file(path, now));
    }
}

fn collect_account_watches(out: &mut Vec<WatchedFile>, now: SystemTime) {
    for home in crate::account_files::homes() {
        let stamp = PathStamp::capture(&home);
        if stamp == PathStamp::Missing {
            out.push(WatchedFile::metadata_only(home, stamp));
            continue;
        }
        let subdirs = [".honcho", ".hermes", ".brv-cli", ".npm-global"];
        let any_subdir = subdirs.iter().any(|dir| home.join(dir).exists());
        if !any_subdir && !stamp.is_racy(now) {
            out.push(WatchedFile::metadata_only(home, stamp));
            continue;
        }
        for rel in [
            ".honcho/config.json",
            ".hermes/honcho.json",
            ".brv-cli/bin/brv",
            ".npm-global/bin/brv",
        ] {
            out.push(WatchedFile::capture_file(home.join(rel), now));
        }
    }
    out.push(WatchedFile::capture_file(
        PathBuf::from("/usr/local/bin/brv"),
        now,
    ));
}

fn collect_watched_path_dirs(now: SystemTime) -> Vec<(PathBuf, PathStamp)> {
    let Some(path_os) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for dir in std::env::split_paths(&path_os) {
        if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
            unique.push(dir);
        }
    }
    let watch_all = unique.len() <= FULL_WATCH_MAX_PATH_DIRS;
    unique
        .into_iter()
        .filter_map(|dir| {
            let stamp = PathStamp::capture(&dir);
            (watch_all || stamp.is_recently_modified(now, RECENT_PATH_DIR_WINDOW))
                .then_some((dir, stamp))
        })
        .collect()
}

fn preferred_provider_order() -> Vec<String> {
    std::env::var("HERMES_MEMORY_PROVIDER_ORDER")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|tok| tok.trim().to_ascii_lowercase())
                .filter(|tok| !tok.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            vec![
                "contextlattice".to_string(),
                "honcho".to_string(),
                "supermemory".to_string(),
                "mem0".to_string(),
                "hindsight".to_string(),
                "retaindb".to_string(),
                "openviking".to_string(),
                "byterover".to_string(),
                "holographic".to_string(),
            ]
        })
}

fn sort_discovered_by_preferred_order(
    mut discovered: Vec<(BundledPluginKind, Arc<dyn MemoryProviderPlugin>)>,
) -> Vec<(BundledPluginKind, Arc<dyn MemoryProviderPlugin>)> {
    let order = preferred_provider_order();
    let mut rank = HashMap::new();
    for (idx, name) in order.iter().enumerate() {
        rank.insert(name.as_str(), idx);
    }
    discovered.sort_by(|(_, a), (_, b)| {
        let a_name = a.name().to_ascii_lowercase();
        let b_name = b.name().to_ascii_lowercase();
        let ar = rank.get(a_name.as_str()).copied().unwrap_or(usize::MAX);
        let br = rank.get(b_name.as_str()).copied().unwrap_or(usize::MAX);
        ar.cmp(&br).then_with(|| a_name.cmp(&b_name))
    });
    discovered
}

fn probe_available_providers() -> Vec<(BundledPluginKind, Arc<dyn MemoryProviderPlugin>)> {
    let mut discovered = Vec::new();
    for kind in ALL_BUNDLED_PLUGINS {
        let provider = kind.build();
        if provider.is_available() {
            tracing::info!("Discovered memory provider: {}", provider.name());
            discovered.push((kind, provider));
        }
    }
    sort_discovered_by_preferred_order(discovered)
}

fn lookup_cached_discovery(
    env_digest: [u8; 32],
    now: Instant,
    wall_now: SystemTime,
    ttl: Duration,
) -> Option<Vec<Arc<dyn MemoryProviderPlugin>>> {
    let cache = DISCOVERY_CACHE
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    let entry = cache.as_ref()?;
    if entry.env_digest != env_digest || !entry.is_fresh(now, wall_now, ttl) {
        return None;
    }
    Some(
        entry
            .kinds
            .iter()
            .copied()
            .map(BundledPluginKind::build)
            .collect(),
    )
}

fn store_cached_discovery(entry: DiscoveryCacheEntry, wall_now: SystemTime) {
    if entry
        .watched_files
        .iter()
        .any(|w| w.is_unverifiable_racy(wall_now))
    {
        return;
    }
    let mut cache = DISCOVERY_CACHE
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    *cache = Some(entry);
}

fn discover_available_providers_at(
    now: Instant,
    wall_now: SystemTime,
    ttl: Duration,
) -> Vec<Arc<dyn MemoryProviderPlugin>> {
    let env_digest = discovery_env_digest();
    if let Some(cached) = lookup_cached_discovery(env_digest, now, wall_now, ttl) {
        return cached;
    }

    let mut watched_files = Vec::new();
    collect_home_config_watches(&mut watched_files, wall_now);
    collect_account_watches(&mut watched_files, wall_now);
    let watched_path_dirs = collect_watched_path_dirs(wall_now);

    let discovered = probe_available_providers();
    let has_byterover = discovered
        .iter()
        .any(|(kind, _)| *kind == BundledPluginKind::ByteRover);
    if has_byterover {
        if let Ok(brv_path) = which::which("brv") {
            let stamp = PathStamp::capture(&brv_path);
            watched_files.push(WatchedFile::metadata_only(brv_path, stamp));
        }
    }
    let kinds: Vec<BundledPluginKind> = discovered.iter().map(|(kind, _)| *kind).collect();
    let providers: Vec<Arc<dyn MemoryProviderPlugin>> = discovered
        .into_iter()
        .map(|(_, provider)| provider)
        .collect();

    store_cached_discovery(
        DiscoveryCacheEntry {
            cached_at: now,
            env_digest,
            kinds,
            has_byterover,
            watched_files,
            watched_path_dirs,
        },
        wall_now,
    );
    providers
}

/// Discover and return all available bundled memory providers.
///
/// Checks each provider's `is_available()` without making network calls.
/// Returns them in priority order (API-first, then CLI/local).
pub fn discover_available_providers() -> Vec<Arc<dyn MemoryProviderPlugin>> {
    discover_available_providers_at(Instant::now(), SystemTime::now(), DISCOVERY_CACHE_TTL)
}

/// Auto-register the first available external memory provider into the
/// given MemoryManager. Returns the name of the registered provider, if any.
pub fn auto_register_provider(
    manager: &mut crate::memory_manager::MemoryManager,
) -> Option<String> {
    auto_register_providers(manager).into_iter().next()
}

/// Auto-register all available external memory providers into the given
/// MemoryManager. Returns registered provider names in discovery order.
pub fn auto_register_providers(manager: &mut crate::memory_manager::MemoryManager) -> Vec<String> {
    let providers = discover_available_providers();
    let mut names = Vec::new();
    for provider in providers {
        let name = provider.name().to_string();
        manager.add_provider(provider);
        names.push(name);
    }
    names
}

/// Build and initialize a memory manager using all discovered providers.
pub fn build_initialized_memory_manager(
    session_id: &str,
    hermes_home: &str,
    nudge_threshold: u32,
) -> Option<Arc<Mutex<MemoryManager>>> {
    let mut manager = MemoryManager::new().with_nudge_threshold(nudge_threshold.max(1));
    let _ = auto_register_providers(&mut manager);
    for provider in manager.providers() {
        provider.initialize(session_id, hermes_home);
    }
    Some(Arc::new(Mutex::new(manager)))
}

/// The coverage variables a test's child process needs after `env_clear`
/// and a change of working directory, from this process's own.
#[cfg(test)]
pub(crate) fn child_coverage_environment() -> Vec<(&'static str, std::path::PathBuf)> {
    std::env::var_os("LLVM_PROFILE_FILE")
        .map(|profile| coverage_environment(profile.into(), std::env::var_os("TMPDIR")))
        .unwrap_or_default()
}

/// `LLVM_PROFILE_FILE` made absolute, with `%p` added when it has neither
/// `%p` nor `%m` so the child does not write over the parent's profile. A
/// `%t` pattern stays as it is and takes an absolute `TMPDIR` with it.
#[cfg(test)]
fn coverage_environment(
    mut profile: std::path::PathBuf,
    temp: Option<std::ffi::OsString>,
) -> Vec<(&'static str, std::path::PathBuf)> {
    let shared = {
        let template = profile.to_string_lossy();
        !template.contains("%p") && !template.contains("%m")
    };
    if shared {
        profile.as_mut_os_string().push(".%p.profraw");
    }
    let temp_relative = profile.starts_with("%t");
    let temp = temp
        .filter(|path| temp_relative && !path.is_empty())
        .map(|path| std::path::absolute(path).expect("absolute temporary directory"));
    let profile = if temp_relative {
        profile
    } else {
        std::path::absolute(profile).expect("absolute LLVM profile path")
    };
    std::iter::once(("LLVM_PROFILE_FILE", profile))
        .chain(temp.map(|path| ("TMPDIR", path)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::Command;

    #[test]
    fn child_coverage_environment_preserves_paths_across_directories() {
        let cwd = std::env::current_dir().unwrap();
        let relative = PathBuf::from("coverage/%p.profraw");
        let absolute = cwd.join(&relative);
        let temp_pattern = PathBuf::from("%t/%p.profraw");
        let shared = PathBuf::from("coverage/shared.profraw");
        let cases = [
            (shared, None),
            (relative, Some("tmp".into())),
            (absolute.clone(), Some("tmp".into())),
            (temp_pattern.clone(), Some("tmp".into())),
            (temp_pattern.clone(), None),
            (temp_pattern.clone(), Some(OsString::new())),
        ];
        let environments = cases.map(|(profile, temp)| coverage_environment(profile, temp));
        let expected = [
            // Without %p or %m the child would write over the parent's profile.
            vec![(
                "LLVM_PROFILE_FILE",
                cwd.join("coverage/shared.profraw.%p.profraw"),
            )],
            vec![("LLVM_PROFILE_FILE", absolute.clone())],
            vec![("LLVM_PROFILE_FILE", absolute)],
            vec![
                ("LLVM_PROFILE_FILE", temp_pattern.clone()),
                ("TMPDIR", cwd.join("tmp")),
            ],
            vec![("LLVM_PROFILE_FILE", temp_pattern.clone())],
            vec![("LLVM_PROFILE_FILE", temp_pattern)],
        ];
        assert_eq!(environments, expected);
    }

    #[test]
    fn contextlattice_is_discovered_initialized_and_ordered() {
        const CASE: &str = "HERMES_TEST_CONTEXTLATTICE_AUTO_REGISTRATION";
        if let Ok(case) = std::env::var(CASE) {
            let home = std::env::var("HERMES_HOME").unwrap();
            let manager = build_initialized_memory_manager("carry-fixture", &home, 1).unwrap();
            let manager = manager.lock().unwrap();
            let providers: Vec<&str> = manager
                .providers()
                .iter()
                .map(|provider| provider.name())
                .filter(|name| matches!(*name, "contextlattice" | "holographic"))
                .collect();
            let expected: &[&str] = match case.as_str() {
                "disabled" => &["holographic"],
                "enabled" => &["contextlattice", "holographic"],
                _ => &["holographic", "contextlattice"],
            };
            assert_eq!(providers, expected);
            let mut single = MemoryManager::new();
            assert!(auto_register_provider(&mut single).is_some());
            if case != "disabled" {
                assert_eq!(
                    hermes_config::contextlattice_checkpoint_project(),
                    "checkpoint-fixture"
                );
                let provider = manager.get_provider("contextlattice").unwrap();
                assert!(provider
                    .system_prompt_block()
                    .contains("Project: carry-fixture."));
            }
            return;
        }

        // Keep provider discovery away from the developer's configuration and other tests.
        let executable = std::env::current_exe().unwrap();
        let (_, module) = module_path!().split_once("::").unwrap();
        let test = format!("{module}::contextlattice_is_discovered_initialized_and_ordered");
        for case in ["disabled", "enabled", "custom-order"] {
            let home = tempfile::tempdir().unwrap();
            let mut command = Command::new(&executable);
            command
                .env_clear()
                .env(CASE, case)
                .env("HOME", home.path())
                .env("USERPROFILE", home.path())
                .env("HERMES_HOME", home.path())
                .env("PATH", home.path())
                .current_dir(home.path())
                .envs(child_coverage_environment())
                .args(["--exact", &test]);
            #[cfg(windows)]
            if let Some(system_root) = std::env::var_os("SystemRoot") {
                command.env("SystemRoot", system_root);
            }
            if case != "disabled" {
                command
                    .env("HERMES_ENABLE_CONTEXTLATTICE", "true")
                    .env("CONTEXTLATTICE_PROJECT", "carry-fixture")
                    .env(
                        "HERMES_CONTEXTLATTICE_CHECKPOINT_PROJECT",
                        "checkpoint-fixture",
                    );
            }
            if case == "custom-order" {
                command.env("HERMES_MEMORY_PROVIDER_ORDER", "holographic,contextlattice");
            }
            let output = command.output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let passed = format!("test {test} ... ok");
            assert!(
                output.status.success() && stdout.lines().any(|line| line == passed),
                "{case}: {output:?}"
            );
        }
    }
}
