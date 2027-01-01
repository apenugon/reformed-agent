// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hermes_config::atomic_write_owner_only;
use hermes_core::sync::RwLockExt;

use super::*;

const SETTLED_AGE: Duration = Duration::from_secs(10);

fn set_mtime(path: &Path, mtime: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open mute store for mtime update")
        .set_modified(mtime)
        .expect("update mute store mtime");
}

fn settled_time() -> SystemTime {
    SystemTime::now()
        .checked_sub(SETTLED_AGE)
        .expect("settled timestamp")
}

fn write_settled(path: &Path, body: &str) {
    fs::write(path, body).expect("write mute store fixture");
    set_mtime(path, settled_time());
}

fn cached_fingerprint(cache: &MuteStoreCache, path: &Path) -> Option<FileFingerprint> {
    cache
        .inner
        .read_or_recover()
        .stores
        .get(path)
        .map(|entry| entry.fingerprint)
}

#[test]
fn fingerprint_cacheability_handles_missing_future_recent_and_settled_mtimes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = store_path(tmp.path());
    write_settled(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#);

    let path_meta = fs::metadata(&path).expect("path metadata");
    let handle_meta = fs::File::open(&path)
        .expect("open store")
        .metadata()
        .expect("handle metadata");
    let mut fp = FileFingerprint::from_metadata(&path_meta);
    assert_eq!(fp, FileFingerprint::from_metadata(&handle_meta));

    let now = SystemTime::now();
    assert!(fp.is_cacheable(now), "settled file should be cacheable");
    fp.modified = Some(now - Duration::from_secs(1));
    assert!(!fp.is_cacheable(now), "file within 2 s must not cache");
    fp.modified = Some(now + Duration::from_secs(5));
    assert!(!fp.is_cacheable(now), "future mtime must not cache");
    fp.modified = None;
    assert!(!fp.is_cacheable(now), "missing mtime must not cache");
}

#[test]
fn missing_file_returns_false_without_caching_and_reloads_when_created() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);

    assert!(!is_muted(home, "a:1", 100.0));
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);

    fs::write(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#).expect("create store");
    assert!(is_muted(home, "a:1", 100.0));
    assert_eq!(
        cached_fingerprint(&MUTE_CACHE, &path),
        None,
        "freshly created store stays uncached during settle window"
    );
}

#[test]
fn settled_file_caches_and_invalidates_on_same_length_atomic_rename() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    let first = r#"{"a:1":{"intervals":[[0,null]]}}"#;
    let second = r#"{"b:2":{"intervals":[[0,null]]}}"#;
    assert_eq!(first.len(), second.len());

    write_settled(&path, first);
    assert!(is_muted(home, "a:1", 100.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());

    // Mutate only the cached entries while preserving the fingerprint to prove
    // an unchanged settled store serves from memory without re-reading disk.
    MUTE_CACHE
        .inner
        .write_or_recover()
        .stores
        .get_mut(&path)
        .expect("cached store")
        .entries
        .remove("a:1");
    assert!(!is_muted(home, "a:1", 100.0));

    atomic_write_owner_only(&path, second.as_bytes()).expect("atomic replace");
    assert!(is_muted(home, "b:2", 100.0));
    assert!(!is_muted(home, "a:1", 100.0));
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);
}

#[test]
fn rapid_same_tick_same_length_external_overwrite_never_serves_stale_state() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    let first = r#"{"a:1":{"intervals":[[0,null]]}}"#;
    let second = r#"{"b:2":{"intervals":[[0,null]]}}"#;
    assert_eq!(first.len(), second.len());

    fs::write(&path, first).expect("initial write");
    assert!(is_muted(home, "a:1", 100.0));
    assert!(!is_muted(home, "b:2", 100.0));
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);

    fs::write(&path, second).expect("same-tick same-length overwrite");
    assert!(is_muted(home, "b:2", 100.0));
    assert!(!is_muted(home, "a:1", 100.0));
}

#[test]
fn future_mtime_never_caches_and_observes_immediate_overwrite() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    fs::write(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#).expect("write initial");
    set_mtime(&path, SystemTime::now() + Duration::from_secs(60));

    assert!(is_muted(home, "a:1", 100.0));
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);

    fs::write(&path, r#"{"b:2":{"intervals":[[0,null]]}}"#).expect("overwrite skewed");
    assert!(is_muted(home, "b:2", 100.0));
    assert!(!is_muted(home, "a:1", 100.0));
}

#[test]
fn delete_and_recreate_clears_cache_and_reloads_new_entries() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    let settled = settled_time();

    fs::write(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#).expect("write initial");
    set_mtime(&path, settled);
    assert!(is_muted(home, "a:1", 100.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());

    fs::remove_file(&path).expect("delete store");
    assert!(!is_muted(home, "a:1", 100.0));
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);

    // Identical length and settled mtime exercises NTFS creation-time tunneling.
    fs::write(&path, r#"{"b:2":{"intervals":[[0,null]]}}"#).expect("recreate store");
    set_mtime(&path, settled);
    assert!(!is_muted(home, "a:1", 100.0));
    assert!(is_muted(home, "b:2", 100.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());
}

#[test]
fn corrupt_non_object_invalid_utf8_and_directory_fail_safe_and_recover() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    write_settled(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#);
    assert!(is_muted(home, "a:1", 100.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());

    let broken_payloads: [&[u8]; 5] = [
        b"",
        br#"{"a:1":"#,
        br#"[]"#,
        br#"{"a:1":{"intervals":[[0,null]]}} trailing"#,
        &[0xff, 0xfe, 0x00],
    ];
    for payload in broken_payloads {
        fs::write(&path, payload).expect("write broken payload");
        assert!(!is_muted(home, "a:1", 100.0));
        assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);
        // Settled corrupt payload must also stay uncached and return false.
        set_mtime(&path, settled_time());
        assert!(!is_muted(home, "a:1", 100.0));
        assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);
    }

    fs::remove_file(&path).expect("remove broken store");
    fs::create_dir(&path).expect("create store dir");
    assert!(!is_muted(home, "a:1", 100.0));
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);

    fs::remove_dir(&path).expect("remove store dir");
    write_settled(&path, r#"{"b:2":{"intervals":[[0,null]]}}"#);
    assert!(is_muted(home, "b:2", 100.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());
}

#[test]
fn set_mute_clear_mute_and_expired_pruning_are_immediately_visible() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    write_settled(&path, r#"{"a:1":{"intervals":[[100.0,160.0]]}}"#);

    // Cached intervals evaluate timestamps dynamically without reloading.
    assert!(is_muted(home, "a:1", 120.0));
    assert!(!is_muted(home, "a:1", 160.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());

    // Local mute clears the cache entry so subsequent checks see updates immediately.
    set_mute(&path, "b:2", None, 200.0).expect("mute b:2");
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);
    assert!(is_muted(home, "b:2", 200.0));

    // Re-settle, then lift b:2 and verify clear_mute invalidates immediately.
    set_mtime(&path, settled_time());
    assert!(is_muted(home, "b:2", 250.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());
    assert!(clear_mute(&path, "b:2", 300.0).expect("clear b:2"));
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &path), None);
    assert!(!is_muted(home, "b:2", 300.0));

    // Pruning expired closed entries on a later mute removes old chats cleanly.
    set_mute(&path, "c:3", None, 10_000.0).expect("mute c:3 and prune");
    assert!(!is_muted(home, "a:1", 120.0));
    assert!(!is_muted(home, "b:2", 250.0));
    assert!(is_muted(home, "c:3", 10_000.0));

    // External replacement after local write must never hit stale pre-settle state.
    write_settled(&path, r#"{"d:4":{"intervals":[[0,null]]}}"#);
    assert!(is_muted(home, "d:4", 10_000.0));
    assert!(!is_muted(home, "c:3", 10_000.0));
}

#[test]
fn reload_and_check_handles_double_check_hit_and_unsettled_race() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = store_path(tmp.path());
    let cache = MuteStoreCache::with_capacity(4);
    write_settled(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#);

    assert!(cache.is_muted(&path, "a:1", 100.0));
    let cached = cached_fingerprint(&cache, &path).expect("cached fp");

    // Mutate only in-memory entries to prove reload_and_check returns from double-check.
    cache
        .inner
        .write_or_recover()
        .stores
        .get_mut(&path)
        .expect("entry")
        .entries
        .remove("a:1");
    assert!(!cache.reload_and_check(&path, "a:1", 100.0, cached));

    // Simulate a file overwritten into the unsettled window between stat and reload.
    fs::write(&path, r#"{"b:2":{"intervals":[[0,null]]}}"#).expect("fresh write");
    let mut stale_fp = cached;
    stale_fp.len = 0;
    assert!(cache.reload_and_check(&path, "b:2", 100.0, stale_fp));
    assert_eq!(cached_fingerprint(&cache, &path), None);
}

#[test]
fn cache_evicts_at_capacity_and_invalidates_fingerprint_aliases() {
    let cache = MuteStoreCache::with_capacity(2);
    let dirs = [
        tempfile::tempdir().expect("d1"),
        tempfile::tempdir().expect("d2"),
        tempfile::tempdir().expect("d3"),
    ];
    let paths: Vec<PathBuf> = dirs.iter().map(|d| store_path(d.path())).collect();
    for (idx, path) in paths.iter().enumerate() {
        let pad = "0".repeat(idx + 1);
        let body = format!(r#"{{"c:{pad}":{{"intervals":[[0,null]]}}}}"#);
        fs::write(path, body).expect("write store");
        let age = Duration::from_secs(10 + idx as u64);
        set_mtime(path, SystemTime::now().checked_sub(age).expect("settled"));
        assert!(cache.is_muted(path, &format!("c:{pad}"), 10.0));
    }
    assert_eq!(cache.inner.read_or_recover().stores.len(), 1);
    assert!(cached_fingerprint(&cache, &paths[2]).is_some());

    // Populate two entries and verify fingerprint-based alias invalidation keeps the other.
    assert!(cache.is_muted(&paths[0], "c:0", 10.0));
    let fp0 = cached_fingerprint(&cache, &paths[0]).expect("fp0");
    let alias_path = dirs[0].path().join("alias.json");
    cache.invalidate(&alias_path, Some(fp0));
    assert_eq!(cached_fingerprint(&cache, &paths[0]), None);
    assert!(cached_fingerprint(&cache, &paths[2]).is_some());

    // Overwriting a settled file with a different settled length misses the fingerprint filter.
    write_settled(&paths[2], r#"{"c:999999":{"intervals":[[0,null]]}}"#);
    assert!(cache.is_muted(&paths[2], "c:999999", 10.0));
    assert!(!cache.is_muted(&paths[2], "c:000", 10.0));
}

#[test]
fn poisoned_cache_lock_recovers_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = store_path(tmp.path());
    write_settled(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#);

    let shared = Arc::new(MuteStoreCache::with_capacity(4));
    let poisoner = Arc::clone(&shared);
    let handle = std::thread::spawn(move || {
        let _guard = poisoner.inner.write().expect("lock before panic");
        panic!("intentional mute cache poison");
    });
    assert!(handle.join().is_err());
    assert!(shared.inner.is_poisoned());

    assert!(shared.is_muted(&path, "a:1", 10.0));
    assert!(cached_fingerprint(&shared, &path).is_some());
    shared.invalidate(&path, None);
    assert_eq!(cached_fingerprint(&shared, &path), None);
}

fn exercise_concurrent_writer(home: &Path, id: usize) {
    let key = format!("worker:{id}");
    assert_eq!(handle_mute(home, &key, "", || 120.0), MUTED);
    assert_eq!(handle_mute(home, &key, "", || 130.0), UNMUTED);
    assert!(handle_mute(home, &key, "1h", || 140.0).starts_with("🔇 Muted for 1h 0m."));
}

#[test]
fn concurrent_eight_thread_reads_and_writes_stay_consistent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    let bystander = chat_key("discord", "bystander");
    set_mute(&path, &bystander, None, 100.0).expect("seed bystander");
    set_mtime(&path, settled_time());
    assert!(is_muted(home, &bystander, 100.0));

    let done = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        for reader_id in 0..4 {
            let done_flag = Arc::clone(&done);
            let bystander = &bystander;
            scope.spawn(move || {
                let probe = format!("unmuted:{reader_id}");
                while !done_flag.load(Ordering::Relaxed) {
                    assert!(is_muted(home, bystander, 150.0));
                    assert!(!is_muted(home, &probe, 150.0));
                    let _ = is_muted(home, "worker:0", 150.0);
                }
            });
        }
        let writers: Vec<_> = (0..4)
            .map(|id| scope.spawn(move || exercise_concurrent_writer(home, id)))
            .collect();
        for writer in writers {
            writer.join().expect("writer thread");
        }
        done.store(true, Ordering::Relaxed);
    });

    assert!(is_muted(home, &bystander, 150.0));
    for id in 0..4 {
        let key = format!("worker:{id}");
        assert!(is_muted(home, &key, 150.0));
        assert!(!is_muted(home, &key, 4_000.0));
    }
}

#[cfg(unix)]
#[test]
fn unix_atomic_rename_with_identical_settled_mtime_invalidates_via_inode() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let path = store_path(home);
    let staging = tmp.path().join("chat_mutes.staging");
    let settled = settled_time();

    fs::write(&path, r#"{"a:1":{"intervals":[[0,null]]}}"#).expect("write v1");
    set_mtime(&path, settled);
    assert!(is_muted(home, "a:1", 100.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &path).is_some());

    fs::write(&staging, r#"{"b:2":{"intervals":[[0,null]]}}"#).expect("write v2");
    set_mtime(&staging, settled);
    fs::rename(&staging, &path).expect("atomic rename");

    assert!(!is_muted(home, "a:1", 100.0));
    assert!(is_muted(home, "b:2", 100.0));
}

#[cfg(unix)]
#[test]
fn unix_symlink_store_update_invalidates_cached_home_entry() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let shared = tmp.path().join("shared.json");
    let home = tmp.path().join("home");
    fs::create_dir(&home).expect("create home");
    std::os::unix::fs::symlink(&shared, store_path(&home)).expect("link store");

    write_settled(&shared, r#"{"a:1":{"intervals":[[0,null]]}}"#);
    assert!(is_muted(&home, "a:1", 100.0));
    assert!(cached_fingerprint(&MUTE_CACHE, &store_path(&home)).is_some());

    assert_eq!(handle_mute(&home, "a:1", "", || 200.0), UNMUTED);
    assert_eq!(cached_fingerprint(&MUTE_CACHE, &store_path(&home)), None);
    assert!(!is_muted(&home, "a:1", 200.0));
}
