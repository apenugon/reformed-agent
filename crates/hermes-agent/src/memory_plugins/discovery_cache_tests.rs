// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use super::config_io::tests::EnvGuard;
use super::{
    collect_watched_path_dirs, dir_has_brv_entry, discover_available_providers,
    discover_available_providers_at, discovery_env_digest, lookup_cached_discovery, WatchedFile,
    DISCOVERY_CACHE, DISCOVERY_CACHE_TTL, DISCOVERY_ENV_VARS, TEST_ENV_LOCK,
};

fn provider_names(
    providers: &[Arc<dyn crate::memory_manager::MemoryProviderPlugin>],
) -> Vec<String> {
    providers.iter().map(|p| p.name().to_string()).collect()
}

fn isolated_env_guards(home: &Path, acct: &Path, path_dir: Option<&Path>) -> Vec<EnvGuard> {
    let mut guards: Vec<EnvGuard> = DISCOVERY_ENV_VARS
        .iter()
        .filter(|key| !matches!(**key, "PATH" | "PATHEXT"))
        .map(|key| EnvGuard::remove(key))
        .collect();
    guards.push(EnvGuard::set("HERMES_HOME", home));
    guards.push(EnvGuard::set("HOME", acct));
    guards.push(EnvGuard::set("USERPROFILE", acct));
    match path_dir {
        Some(dir) => guards.push(EnvGuard::set("PATH", dir)),
        None => guards.push(EnvGuard::remove("PATH")),
    }
    guards
}

fn reset_discovery_cache() {
    *DISCOVERY_CACHE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

#[cfg(windows)]
fn write_fake_brv(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("brv.cmd");
    std::fs::write(&path, "@echo off\r\n").expect("write fake brv.cmd");
    path
}

#[cfg(not(windows))]
fn write_fake_brv(dir: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("brv");
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").expect("write fake brv");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod brv");
    path
}

#[test]
fn discovery_cache_reuses_fresh_instances_and_invalidates_on_env_and_ttl() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    reset_discovery_cache();
    let tmp = tempfile::tempdir().expect("tempdir");
    let _guards = isolated_env_guards(
        &tmp.path().join("missing-home"),
        &tmp.path().join("missing-acct"),
        None,
    );

    let (t0, wall) = (Instant::now(), SystemTime::now() + Duration::from_secs(120));
    let first = discover_available_providers_at(t0, wall, DISCOVERY_CACHE_TTL);
    let second =
        discover_available_providers_at(t0 + Duration::from_secs(1), wall, DISCOVERY_CACHE_TTL);
    assert_eq!(provider_names(&first), vec!["holographic"]);
    assert_eq!(provider_names(&second), vec!["holographic"]);
    assert!(!Arc::ptr_eq(&first[0], &second[0]));

    let after_ttl = discover_available_providers_at(
        t0 + DISCOVERY_CACHE_TTL + Duration::from_secs(1),
        wall,
        DISCOVERY_CACHE_TTL,
    );
    assert_eq!(provider_names(&after_ttl), vec!["holographic"]);

    let _cl = EnvGuard::set("HERMES_ENABLE_CONTEXTLATTICE", "true");
    let with_cl =
        discover_available_providers_at(t0 + Duration::from_secs(2), wall, DISCOVERY_CACHE_TTL);
    assert_eq!(
        provider_names(&with_cl),
        vec!["contextlattice", "holographic"]
    );

    let _order = EnvGuard::set("HERMES_MEMORY_PROVIDER_ORDER", "holographic,contextlattice");
    let reordered =
        discover_available_providers_at(t0 + Duration::from_secs(2), wall, DISCOVERY_CACHE_TTL);
    assert_eq!(
        provider_names(&reordered),
        vec!["holographic", "contextlattice"]
    );
}

#[test]
fn discovery_cache_invalidates_on_same_tick_config_write() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    reset_discovery_cache();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (home, acct, bin_dir) = (
        tmp.path().join("home"),
        tmp.path().join("acct"),
        tmp.path().join("bin"),
    );
    for dir in [&home, &acct, &bin_dir] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }
    let _guards = isolated_env_guards(&home, &acct, Some(&bin_dir));
    #[cfg(windows)]
    let _pathext = EnvGuard::set("PATHEXT", ".CMD;.EXE");

    assert_eq!(
        provider_names(&discover_available_providers()),
        vec!["holographic"]
    );
    assert_eq!(
        provider_names(&discover_available_providers()),
        vec!["holographic"]
    );

    let sm_path = home.join("supermemory.json");
    std::fs::write(&sm_path, r#"{"api_key": "        "}"#).expect("write disabled");
    assert_eq!(
        provider_names(&discover_available_providers()),
        vec!["holographic"]
    );
    std::fs::write(&sm_path, r#"{"api_key": "testkey1"}"#).expect("overwrite enabled");
    assert_eq!(
        provider_names(&discover_available_providers()),
        vec!["supermemory", "holographic"]
    );
}

#[test]
fn discovery_cache_tracks_brv_in_path_and_home_dir() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    reset_discovery_cache();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (home, acct, bin_dir) = (
        tmp.path().join("home"),
        tmp.path().join("acct"),
        tmp.path().join("bin"),
    );
    for dir in [&home, &acct, &bin_dir] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }
    let _guards = isolated_env_guards(&home, &acct, Some(&bin_dir));
    #[cfg(windows)]
    let _pathext = EnvGuard::set("PATHEXT", ".CMD;.EXE");

    assert!(!dir_has_brv_entry(&tmp.path().join("nonexistent-dir")));
    let plain_dir = tmp.path().join("plain-brv");
    std::fs::create_dir_all(&plain_dir).expect("mkdir plain-brv");
    std::fs::write(plain_dir.join("brv"), "").expect("write plain brv");
    assert!(dir_has_brv_entry(&plain_dir));
    assert_eq!(
        provider_names(&discover_available_providers()),
        vec!["holographic"]
    );

    let brv = write_fake_brv(&bin_dir);
    assert!(dir_has_brv_entry(&bin_dir));
    let with_brv = provider_names(&discover_available_providers());
    assert!(with_brv.iter().any(|name| name == "byterover"));
    assert_eq!(provider_names(&discover_available_providers()), with_brv);
    std::fs::remove_file(&brv).expect("remove fake brv");
    assert!(!provider_names(&discover_available_providers())
        .iter()
        .any(|n| n == "byterover"));

    let home_brv = acct.join(".brv-cli").join("bin").join("brv");
    std::fs::create_dir_all(home_brv.parent().expect("parent")).expect("mkdir .brv-cli/bin");
    std::fs::write(&home_brv, "").expect("write home brv");
    assert!(provider_names(&discover_available_providers())
        .iter()
        .any(|n| n == "byterover"));
    std::fs::remove_file(&home_brv).expect("remove home brv");
    assert!(!provider_names(&discover_available_providers())
        .iter()
        .any(|n| n == "byterover"));
}

#[test]
fn discovery_cache_handles_settled_dirs_and_large_path_lists() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    reset_discovery_cache();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (home, acct) = (tmp.path().join("home"), tmp.path().join("acct"));
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(&acct).expect("mkdir acct");

    let mut dirs = Vec::new();
    for idx in 0..10 {
        let dir = tmp.path().join(format!("p{idx}"));
        std::fs::create_dir_all(&dir).expect("mkdir path dir");
        dirs.push(dir);
    }
    let joined: OsString = std::env::join_paths(&dirs).expect("join PATH");
    let _guards = isolated_env_guards(&home, &acct, None);
    let _path = EnvGuard::set("PATH", &joined);

    assert_eq!(collect_watched_path_dirs(SystemTime::now()).len(), 10);
    let future = SystemTime::now() + Duration::from_secs(120);
    assert!(collect_watched_path_dirs(future).is_empty());

    let t0 = Instant::now();
    assert_eq!(
        provider_names(&discover_available_providers_at(
            t0,
            future,
            DISCOVERY_CACHE_TTL
        )),
        vec!["holographic"]
    );
    assert_eq!(
        provider_names(&discover_available_providers_at(
            t0,
            future,
            DISCOVERY_CACHE_TTL
        )),
        vec!["holographic"]
    );

    let probe_file = home.join("probe.json");
    std::fs::write(&probe_file, "{}").expect("write probe");
    let watched = WatchedFile::capture_file(probe_file.clone(), future);
    assert!(watched.is_fresh(future));
    std::fs::write(&probe_file, r#"{"changed":true}"#).expect("rewrite probe");
    assert!(!watched.is_fresh(future));
}

#[test]
fn discovery_cache_covers_all_plugin_kinds_via_env() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    reset_discovery_cache();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (home, acct) = (tmp.path().join("home"), tmp.path().join("acct"));
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(acct.join(".honcho")).expect("mkdir .honcho");
    std::fs::write(acct.join(".honcho/config.json"), r#"{"enabled": true}"#).expect("write honcho");

    let _guards = isolated_env_guards(&home, &acct, None);
    let _hindsight = EnvGuard::set("HINDSIGHT_MODE", "local_external");
    let _retain = EnvGuard::set("RETAINDB_API_KEY", "test-retain-token");
    let _ov = EnvGuard::set("OPENVIKING_ENDPOINT", "http://127.0.0.1:9");
    let _mem0 = EnvGuard::set("MEM0_HOST", "http://127.0.0.1:9");

    let found = provider_names(&discover_available_providers());
    for expected in [
        "honcho",
        "hindsight",
        "retaindb",
        "openviking",
        "mem0",
        "holographic",
    ] {
        assert!(
            found.iter().any(|name| name == expected),
            "missing {expected} in {found:?}"
        );
    }
    assert_eq!(provider_names(&discover_available_providers()), found);
}

#[test]
fn discovery_cache_tracks_ultra_home_and_rejects_unreadable_racy_files() {
    let _lock = TEST_ENV_LOCK.lock().expect("env lock");
    reset_discovery_cache();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (u1, u2, acct) = (
        tmp.path().join("ultra-1"),
        tmp.path().join("ultra-2"),
        tmp.path().join("acct"),
    );
    for dir in [&u1, &u2, &acct] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }

    let _guards = isolated_env_guards(&u1, &acct, None);
    let (t0, settled) = (Instant::now(), SystemTime::now() + Duration::from_secs(60));
    let _ultra1 = EnvGuard::set("HERMES_AGENT_ULTRA_HOME", &u1);
    let d1 = discovery_env_digest();
    assert_eq!(
        provider_names(&discover_available_providers_at(
            t0,
            settled,
            DISCOVERY_CACHE_TTL
        )),
        vec!["holographic"]
    );
    assert!(lookup_cached_discovery(d1, t0, settled, DISCOVERY_CACHE_TTL).is_some());

    let _ultra2 = EnvGuard::set("HERMES_AGENT_ULTRA_HOME", &u2);
    let d2 = discovery_env_digest();
    assert_ne!(d1, d2);
    assert!(lookup_cached_discovery(d2, t0, settled, DISCOVERY_CACHE_TTL).is_none());

    reset_discovery_cache();
    let unreadable_cfg = u1.join("supermemory.json");
    std::fs::create_dir_all(&unreadable_cfg).expect("mkdir unreadable supermemory.json");
    let now = SystemTime::now();
    assert!(!WatchedFile::capture_file(unreadable_cfg, now).is_fresh(now));
    assert_eq!(
        provider_names(&discover_available_providers()),
        vec!["holographic"]
    );
    assert!(DISCOVERY_CACHE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_none());
}
