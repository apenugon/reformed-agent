// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use hermes_config::loader::atomic_write_owner_only;
use hermes_core::sync::RwLockExt;
use tempfile::TempDir;

use super::FileFingerprint;
use super::RevocationStore;

const SETTLED_AGE: Duration = Duration::from_secs(10);

fn set_mtime(path: &Path, mtime: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open revocation file for mtime update")
        .set_modified(mtime)
        .expect("update revocation file mtime");
}

fn write_settled(path: &Path, body: &str) {
    fs::write(path, body).expect("write revocation fixture");
    let settled = SystemTime::now()
        .checked_sub(SETTLED_AGE)
        .expect("settled timestamp");
    set_mtime(path, settled);
}

fn cached_fingerprint(store: &RevocationStore) -> Option<FileFingerprint> {
    store.cache.read_or_recover().fingerprint
}

#[test]
fn fingerprint_cacheability_handles_missing_future_recent_and_settled_mtimes() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("revoked.json");
    write_settled(&path, r#"{"sid-aaaa": 9000}"#);

    let path_meta = fs::metadata(&path).expect("path metadata");
    let handle_meta = fs::File::open(&path)
        .expect("open file")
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
fn missing_file_uses_fast_path_and_reloads_when_created() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("missing.json");
    let store = RevocationStore::new(path.clone());

    assert!(store.is_revoked("", 1_000), "empty sid must fail closed");
    assert!(!store.is_revoked("sid-aaaa", 1_000));
    assert_eq!(cached_fingerprint(&store), None);

    fs::write(&path, r#"{"sid-aaaa": 9000}"#).expect("create revocation file");
    assert!(store.is_revoked("sid-aaaa", 1_000));
}

#[test]
fn settled_file_caches_and_invalidates_on_same_length_atomic_rename() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("revoked.json");
    write_settled(&path, r#"{"sid-aaaa": 9000}"#);
    let store = RevocationStore::new(path.clone());

    assert!(store.is_revoked("sid-aaaa", 1_000));
    assert!(cached_fingerprint(&store).is_some());

    // Remove the in-memory entry while keeping the cached fingerprint to prove
    // an unchanged settled file serves from cache without re-reading disk.
    store.cache.write_or_recover().entries.remove("sid-aaaa");
    assert!(!store.is_revoked("sid-aaaa", 1_000));

    let replacement = br#"{"sid-bbbb": 9000}"#;
    assert_eq!(replacement.len(), r#"{"sid-aaaa": 9000}"#.len());
    atomic_write_owner_only(&path, replacement).expect("atomic replace");

    assert!(store.is_revoked("sid-bbbb", 1_000));
    assert_eq!(
        cached_fingerprint(&store),
        None,
        "freshly replaced file stays uncached during settle window"
    );
}

#[test]
fn rapid_same_length_external_overwrite_never_serves_stale_state() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("revoked.json");
    fs::write(&path, r#"{"sid-aaaa": 9000}"#).expect("initial write");
    let store = RevocationStore::new(path.clone());

    assert!(store.is_revoked("sid-aaaa", 1_000));
    assert!(!store.is_revoked("sid-bbbb", 1_000));
    assert_eq!(cached_fingerprint(&store), None);

    fs::write(&path, r#"{"sid-bbbb": 9000}"#).expect("same-tick same-length overwrite");
    assert!(store.is_revoked("sid-bbbb", 1_000));
    assert!(store.is_revoked("sid-aaaa", 1_000));

    fs::write(&path, r#"{"sid-bbbb": 9500}"#).expect("extend expiry externally");
    assert!(store.is_revoked("sid-bbbb", 9_499));
    fs::write(&path, r#"{"sid-bbbb": 5000}"#).expect("lower expiry externally");
    assert!(
        store.is_revoked("sid-bbbb", 9_499),
        "disk merge must retain maximum expiry"
    );
}

#[test]
fn future_mtime_never_caches_and_observes_immediate_overwrite() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("future.json");
    fs::write(&path, r#"{"sid-aaaa": 9000}"#).expect("write initial");
    set_mtime(&path, SystemTime::now() + Duration::from_secs(60));
    let store = RevocationStore::new(path.clone());

    assert!(store.is_revoked("sid-aaaa", 1_000));
    assert_eq!(cached_fingerprint(&store), None);

    fs::write(&path, r#"{"sid-bbbb": 9000}"#).expect("overwrite skewed file");
    assert!(store.is_revoked("sid-bbbb", 1_000));
}

#[test]
fn delete_and_recreate_stays_fail_closed_and_loads_new_entries() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("revoked.json");
    let settled = SystemTime::now()
        .checked_sub(SETTLED_AGE)
        .expect("settled timestamp");
    fs::write(&path, r#"{"sid-aaaa": 9000}"#).expect("write initial");
    set_mtime(&path, settled);
    let store = RevocationStore::new(path.clone());

    assert!(store.is_revoked("sid-aaaa", 1_000));
    assert!(cached_fingerprint(&store).is_some());

    fs::remove_file(&path).expect("delete revocation file");
    assert!(
        store.is_revoked("sid-aaaa", 1_000),
        "deleting file must keep known revocations fail-closed"
    );
    assert_eq!(cached_fingerprint(&store), None);

    fs::write(&path, r#"{"sid-bbbb": 9000}"#).expect("recreate revocation file");
    set_mtime(&path, settled);
    assert!(store.is_revoked("sid-bbbb", 1_000));
    assert!(cached_fingerprint(&store).is_some());
}

#[test]
fn truncated_corrupt_non_object_and_invalid_utf8_preserve_entries_and_recover() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("revoked.json");
    write_settled(&path, r#"{"sid-aaaa": 9000}"#);
    let store = RevocationStore::new(path.clone());

    assert!(store.is_revoked("sid-aaaa", 1_000));
    assert!(cached_fingerprint(&store).is_some());

    let broken_payloads: [&[u8]; 4] = [
        b"",
        br#"{"sid-bbbb":"#,
        br#"["sid-bbbb"]"#,
        &[0xff, 0xfe, 0x00],
    ];
    for payload in broken_payloads {
        fs::write(&path, payload).expect("write broken payload");
        assert!(store.is_revoked("sid-aaaa", 1_000));
        assert!(!store.is_revoked("sid-bbbb", 1_000));
        assert_eq!(cached_fingerprint(&store), None);
    }

    fs::write(&path, r#"{"sid-bbbb": 9000}"#).expect("restore valid json");
    assert!(store.is_revoked("sid-bbbb", 1_000));
}

#[test]
fn local_revoke_clears_fingerprint_preventing_post_settle_stale_read() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("dashboard_auth/revoked.json");
    let store = RevocationStore::new(path.clone());

    store.revoke("sid-aaaa", 9_000, 1_000);
    assert_eq!(cached_fingerprint(&store), None);

    write_settled(&path, r#"{"sid-bbbb": 9000}"#);
    assert!(store.is_revoked("sid-bbbb", 1_000));
    assert!(store.is_revoked("sid-aaaa", 1_000));
}

#[test]
fn reload_and_check_skips_disk_when_double_check_hits() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("revoked.json");
    write_settled(&path, r#"{"sid-aaaa": 9000}"#);
    let store = RevocationStore::new(path);

    assert!(store.is_revoked("sid-aaaa", 1_000));
    let cached = cached_fingerprint(&store);
    assert!(cached.is_some());

    store.cache.write_or_recover().entries.remove("sid-aaaa");
    assert!(!store.reload_and_check("sid-aaaa", 1_000, cached));
}

#[test]
fn concurrent_revoke_and_is_revoked_stay_consistent() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("dashboard_auth/revoked.json");
    let shared = Arc::new(RevocationStore::new(path.clone()));
    let done = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    for reader_id in 0..4 {
        let store = Arc::clone(&shared);
        let done_flag = Arc::clone(&done);
        handles.push(std::thread::spawn(move || {
            let probe = format!("unrevoked-{reader_id}");
            while !done_flag.load(Ordering::Relaxed) {
                assert!(!store.is_revoked(&probe, 1_000));
                let _ = store.is_revoked("shared-0", 1_000);
            }
        }));
    }

    let writer_shared = Arc::clone(&shared);
    let w1 = std::thread::spawn(move || {
        for idx in 0..8 {
            writer_shared.revoke(&format!("shared-{idx}"), 9_000, 1_000);
        }
    });
    let writer_path = path.clone();
    let w2 = std::thread::spawn(move || {
        let independent = RevocationStore::new(writer_path);
        for idx in 0..8 {
            independent.revoke(&format!("peer-{idx}"), 9_000, 1_000);
        }
    });

    w1.join().expect("shared writer");
    w2.join().expect("peer writer");
    done.store(true, Ordering::Relaxed);
    for handle in handles {
        handle.join().expect("reader thread");
    }

    for idx in 0..8 {
        assert!(shared.is_revoked(&format!("shared-{idx}"), 1_000));
        assert!(shared.is_revoked(&format!("peer-{idx}"), 1_000));
    }
    assert!(!shared.is_revoked("never-revoked", 1_000));
}

#[cfg(unix)]
#[test]
fn unix_atomic_rename_with_identical_mtime_and_length_invalidates_via_inode() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("revoked.json");
    let staging = dir.path().join("revoked.staging");
    let settled = SystemTime::now()
        .checked_sub(Duration::from_secs(30))
        .expect("settled timestamp");

    fs::write(&path, r#"{"sid-aaaa": 9000}"#).expect("write v1");
    set_mtime(&path, settled);
    let store = RevocationStore::new(path.clone());
    assert!(store.is_revoked("sid-aaaa", 1_000));
    assert!(cached_fingerprint(&store).is_some());

    fs::write(&staging, r#"{"sid-bbbb": 9000}"#).expect("write staging v2");
    set_mtime(&staging, settled);
    fs::rename(&staging, &path).expect("atomic rename");

    assert!(store.is_revoked("sid-bbbb", 1_000));
}
