// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use hermes_config::pinned_dir::{PinnedDir, PinnedEntryKind, PinnedEntryStat};
use sha2::{Digest, Sha256};

use super::snapshot_index_tests::{build_json_snapshot, write_snapshot_file};
use super::{
    build_cache_entry, decode_snapshot_index, encode_snapshot_index, inspect_pinned_snapshot,
    load_snapshot_index, load_snapshot_index_with_limit, render_sessions_list, save_snapshot_index,
    scan_session_snapshots, scan_session_snapshots_async, snapshot_index_cache_path,
    snapshot_worker_count, system_time_to_unix_nanos, CachedSnapshotEntry, SnapshotIntegrity,
    SNAPSHOT_FLAG_HAS_REASON, SNAPSHOT_FLAG_VALID, SNAPSHOT_INDEX_MAGIC,
    SNAPSHOT_INDEX_MAX_ENTRIES,
};

fn set_file_mtime(path: &Path, modified: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open snapshot for mtime")
        .set_times(fs::FileTimes::new().set_modified(modified))
        .expect("set mtime");
}

fn wrap_index_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SNAPSHOT_INDEX_MAGIC);
    out.extend_from_slice(&Sha256::digest(payload));
    out.extend_from_slice(payload);
    out
}

fn seed_twenty_sessions(sessions_dir: &Path, base_time: SystemTime) {
    fs::create_dir_all(sessions_dir).expect("create sessions dir");
    for idx in 0..20 {
        let name = format!("sess-{idx:02}.json");
        let path = write_snapshot_file(
            sessions_dir,
            &name,
            &build_json_snapshot(&format!("sess-{idx:02}"), idx + 1, 16),
        );
        set_file_mtime(&path, base_time + Duration::from_secs(idx as u64));
    }
    write_snapshot_file(sessions_dir, "broken.json", "{corrupt");
    write_snapshot_file(sessions_dir, "notes.txt", "ignored");
    fs::create_dir(sessions_dir.join("subdir.json")).expect("dir named .json");
}

#[cfg(unix)]
struct RestorePermissionsGuard {
    path: std::path::PathBuf,
    permissions: fs::Permissions,
}

#[cfg(unix)]
impl Drop for RestorePermissionsGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, self.permissions.clone());
    }
}

#[test]
fn sidecar_index_codec_round_trips_and_rejects_header_corruption() {
    let mut map = HashMap::new();
    map.insert(
        "valid.json".to_string(),
        CachedSnapshotEntry {
            file_len: 1234,
            modified_unix_nanos: 1_700_000_000_123_456_789,
            valid: true,
            message_count: 42,
            session_id: Some("valid-sid".to_string()),
            reason: None,
        },
    );
    map.insert(
        "invalid.json".to_string(),
        CachedSnapshotEntry {
            file_len: 99,
            modified_unix_nanos: -500_000_000,
            valid: false,
            message_count: 0,
            session_id: None,
            reason: Some("json_invalid: eof".to_string()),
        },
    );

    let encoded = encode_snapshot_index(&map);
    let decoded = decode_snapshot_index(&encoded).expect("round-trip decode");
    assert_eq!(decoded, map);

    let pre_epoch = SystemTime::UNIX_EPOCH - Duration::from_millis(1_500);
    assert_eq!(system_time_to_unix_nanos(pre_epoch), Some(-1_500_000_000));
    let post_epoch = SystemTime::UNIX_EPOCH + Duration::from_millis(2_500);
    assert_eq!(system_time_to_unix_nanos(post_epoch), Some(2_500_000_000));

    assert!(decode_snapshot_index(&encoded[..10]).is_none());
    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 0xff;
    assert!(decode_snapshot_index(&bad_magic).is_none());

    let mut bad_hash = encoded.clone();
    let last = bad_hash.len() - 1;
    bad_hash[last] ^= 0x01;
    assert!(decode_snapshot_index(&bad_hash).is_none());

    let too_many = (SNAPSHOT_INDEX_MAX_ENTRIES as u32 + 1).to_le_bytes();
    assert!(decode_snapshot_index(&wrap_index_payload(&too_many)).is_none());

    let mut with_trailing = encoded[40..].to_vec();
    with_trailing.push(0x00);
    assert!(decode_snapshot_index(&wrap_index_payload(&with_trailing)).is_none());
}

#[test]
fn sidecar_index_codec_rejects_malformed_entry_flags_truncation_and_utf8() {
    let mut bad_flags = Vec::new();
    bad_flags.extend_from_slice(&1u32.to_le_bytes());
    bad_flags.extend_from_slice(&1u32.to_le_bytes());
    bad_flags.push(b'a');
    bad_flags.extend_from_slice(&1u64.to_le_bytes());
    bad_flags.extend_from_slice(&0i128.to_le_bytes());
    bad_flags.push(0x80);
    bad_flags.extend_from_slice(&0u64.to_le_bytes());
    assert!(decode_snapshot_index(&wrap_index_payload(&bad_flags)).is_none());

    let flag_idx = bad_flags.len() - 9;
    let mut valid_with_reason = bad_flags.clone();
    valid_with_reason[flag_idx] = SNAPSHOT_FLAG_VALID | SNAPSHOT_FLAG_HAS_REASON;
    valid_with_reason.extend_from_slice(&1u32.to_le_bytes());
    valid_with_reason.push(b'x');
    assert!(decode_snapshot_index(&wrap_index_payload(&valid_with_reason)).is_none());

    let mut invalid_with_msgs = bad_flags;
    invalid_with_msgs[flag_idx] = 0;
    let count_start = invalid_with_msgs.len() - 8;
    invalid_with_msgs[count_start..].copy_from_slice(&3u64.to_le_bytes());
    assert!(decode_snapshot_index(&wrap_index_payload(&invalid_with_msgs)).is_none());

    let mut truncated_entry = Vec::new();
    truncated_entry.extend_from_slice(&1u32.to_le_bytes());
    truncated_entry.extend_from_slice(&5u32.to_le_bytes());
    truncated_entry.extend_from_slice(b"ab");
    assert!(decode_snapshot_index(&wrap_index_payload(&truncated_entry)).is_none());

    let mut bad_utf8 = Vec::new();
    bad_utf8.extend_from_slice(&1u32.to_le_bytes());
    bad_utf8.extend_from_slice(&2u32.to_le_bytes());
    bad_utf8.extend_from_slice(&[0xff, 0xfe]);
    assert!(decode_snapshot_index(&wrap_index_payload(&bad_utf8)).is_none());
}

#[test]
fn cache_skips_empty_dirs_and_reuses_warm_index_without_rewrite() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let sessions_dir = home.join("sessions");
    let cache_path = snapshot_index_cache_path(home);

    assert!(scan_session_snapshots(&sessions_dir, Some(&cache_path)).is_empty());
    assert!(!cache_path.exists());
    fs::create_dir_all(&sessions_dir).expect("create sessions dir");
    assert!(scan_session_snapshots(&sessions_dir, Some(&cache_path)).is_empty());
    assert!(!cache_path.exists());
    assert_eq!(render_sessions_list(Vec::new()), "No saved sessions.\n");

    let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    seed_twenty_sessions(&sessions_dir, base_time);

    let cold = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    assert_eq!(cold.len(), 22);
    assert!(cache_path.is_file());
    let first_mtime = fs::metadata(&cache_path)
        .expect("cache meta")
        .modified()
        .expect("cache mtime");

    let warm = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    assert_eq!(render_sessions_list(cold), render_sessions_list(warm));
    assert_eq!(
        fs::metadata(&cache_path)
            .expect("cache meta")
            .modified()
            .expect("cache mtime"),
        first_mtime
    );
}

#[test]
fn cache_invalidates_in_place_edits_deletes_and_additions() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let sessions_dir = home.join("sessions");
    let cache_path = snapshot_index_cache_path(home);
    let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    seed_twenty_sessions(&sessions_dir, base_time);
    assert_eq!(
        scan_session_snapshots(&sessions_dir, Some(&cache_path)).len(),
        22
    );

    // Same-size edit with updated mtime invalidates cache.
    let target = sessions_dir.join("sess-00.json");
    let orig = fs::read_to_string(&target).expect("read sess-00");
    let same_len = orig.replace("sess-00", "sess-99");
    assert_eq!(same_len.len(), orig.len());
    fs::write(&target, &same_len).expect("rewrite same len");
    set_file_mtime(&target, base_time + Duration::from_secs(9_999));
    let after_mtime = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    let hit = after_mtime
        .iter()
        .find(|e| e.stem == "sess-00")
        .expect("sess-00 entry");
    assert_eq!(hit.integrity.session_id.as_deref(), Some("sess-99"));

    // Same-mtime edit with changed size invalidates cache.
    let same_mtime = fs::metadata(&target)
        .expect("meta")
        .modified()
        .expect("mtime");
    fs::write(
        &target,
        r#"{"session_info":{"session_id":"sess-99"},"messages":[]} BAD"#,
    )
    .expect("corrupt target");
    set_file_mtime(&target, same_mtime);
    let after_size = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    let hit = after_size
        .iter()
        .find(|e| e.stem == "sess-00")
        .expect("sess-00 entry");
    assert!(!hit.integrity.valid, "size change must invalidate cache");

    // Delete + add updates cached index cleanly.
    fs::remove_file(sessions_dir.join("sess-01.json")).expect("remove sess-01");
    write_snapshot_file(
        &sessions_dir,
        "added.json",
        &build_json_snapshot("added", 5, 8),
    );
    let after_delta = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    assert!(!after_delta.iter().any(|e| e.stem == "sess-01"));
    let added = after_delta
        .iter()
        .find(|e| e.stem == "added")
        .expect("added entry");
    assert_eq!(added.integrity.message_count, 5);
    let (loaded, valid) = load_snapshot_index(&cache_path);
    assert!(valid);
    assert!(!loaded.contains_key("sess-01.json"));
    assert!(loaded.contains_key("added.json"));
}

#[test]
fn cache_self_heals_and_falls_back_on_unwritable_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let sessions_dir = home.join("sessions");
    let cache_path = snapshot_index_cache_path(home);
    let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    seed_twenty_sessions(&sessions_dir, base_time);

    let initial = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    assert_eq!(initial.len(), 22);

    fs::write(&cache_path, b"corrupted cache payload").expect("corrupt cache");
    let healed = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    assert_eq!(healed.len(), 22);
    assert!(
        load_snapshot_index(&cache_path).1,
        "corrupt cache self-heals"
    );

    let (over_map, over_valid) = load_snapshot_index_with_limit(&cache_path, 8);
    assert!(!over_valid);
    assert!(over_map.is_empty());

    assert!(!load_snapshot_index(Path::new("")).1);
    save_snapshot_index(Path::new(""), &HashMap::new());

    let blocker = home.join("cache-blocker");
    fs::write(&blocker, b"not a dir").expect("write blocker");
    assert_eq!(
        scan_session_snapshots(&sessions_dir, Some(&blocker.join("sessions-index.v1"))).len(),
        22
    );
    assert_eq!(
        scan_session_snapshots(
            &sessions_dir,
            Some(&blocker.join("nested").join("sessions-index.v1")),
        )
        .len(),
        22
    );

    let dir_target = home.join("cache-dir-target").join("sessions-index.v1");
    fs::create_dir_all(&dir_target).expect("dir at cache file");
    assert_eq!(
        scan_session_snapshots(&sessions_dir, Some(&dir_target)).len(),
        22
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let ro_dir = home.join("ro-cache");
        fs::create_dir_all(&ro_dir).expect("create ro cache dir");
        let original = fs::metadata(&ro_dir).expect("ro dir meta").permissions();
        let _restore = RestorePermissionsGuard {
            path: ro_dir.clone(),
            permissions: original,
        };
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).expect("chmod 500");
        let ro_res = scan_session_snapshots(&sessions_dir, Some(&ro_dir.join("sessions-index.v1")));
        assert_eq!(ro_res.len(), 22);
    }
}

#[test]
fn build_cache_entry_and_pinned_helpers_cover_race_and_error_guards() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file_path = write_snapshot_file(tmp.path(), "one.json", r#"{"messages":[1]}"#);
    let meta = fs::metadata(&file_path).expect("meta");
    let valid_integrity = SnapshotIntegrity {
        valid: true,
        reason: None,
        session_id: None,
        message_count: 1,
    };
    let read_err = SnapshotIntegrity::invalid("read_failed: denied".to_string());
    let entry_ok = PinnedEntryStat {
        name: OsString::from("one.json"),
        kind: PinnedEntryKind::RegularFile,
        is_link: false,
        len: meta.len(),
        modified: meta.modified().ok(),
    };

    assert!(build_cache_entry(&entry_ok, Some(&meta), Some(&meta), &read_err).is_none());
    assert!(build_cache_entry(&entry_ok, None, Some(&meta), &valid_integrity).is_none());
    let mut wrong_len = entry_ok.clone();
    wrong_len.len = meta.len() + 1;
    assert!(build_cache_entry(&wrong_len, Some(&meta), Some(&meta), &valid_integrity).is_none());

    let mut wrong_mtime = entry_ok.clone();
    wrong_mtime.modified = Some(SystemTime::UNIX_EPOCH + Duration::from_secs(123));
    assert!(build_cache_entry(&wrong_mtime, Some(&meta), Some(&meta), &valid_integrity).is_none());
    assert!(build_cache_entry(&entry_ok, Some(&meta), Some(&meta), &valid_integrity).is_some());

    let pinned = PinnedDir::open_tree(tmp.path())
        .expect("open tree")
        .expect("dir exists");
    let missing_entry = PinnedEntryStat {
        name: OsString::from("gone.json"),
        kind: PinnedEntryKind::RegularFile,
        is_link: false,
        len: 10,
        modified: Some(SystemTime::UNIX_EPOCH),
    };
    let (missing_res, missing_cached) =
        inspect_pinned_snapshot(&pinned, &missing_entry, &mut Vec::new());
    assert!(!missing_res.valid);
    assert!(missing_cached.is_none());

    assert_eq!(snapshot_worker_count(1, 100), 1);
    assert!(snapshot_worker_count(32, 1024) >= 1);
    assert!(snapshot_worker_count(2, 2 * 1024 * 1024) <= 2);
}

#[tokio::test]
async fn async_scanner_handles_large_account_cold_and_warm_scans() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).expect("create sessions dir");
    let cache_path = snapshot_index_cache_path(tmp.path());

    for idx in 0..96 {
        write_snapshot_file(
            &sessions_dir,
            &format!("acct-{idx:04}.json"),
            &build_json_snapshot(&format!("acct-{idx:04}"), (idx % 10) + 1, 64),
        );
    }
    write_snapshot_file(
        &sessions_dir,
        "copy-of-0.json",
        &build_json_snapshot("acct-0000", 1, 64),
    );
    write_snapshot_file(&sessions_dir, "corrupt-1.json", "{not-json");
    write_snapshot_file(
        &sessions_dir,
        "missing-msgs.json",
        r#"{"session_info":{"session_id":"no-msgs"}}"#,
    );
    write_snapshot_file(
        &sessions_dir,
        "trailing.json",
        r#"{"session_info":{"session_id":"t"},"messages":[]} trailing"#,
    );

    let uncached = scan_session_snapshots_async(sessions_dir.clone(), None).await;
    let cold = scan_session_snapshots_async(sessions_dir.clone(), Some(cache_path.clone())).await;
    let warm = scan_session_snapshots_async(sessions_dir, Some(cache_path)).await;

    let rendered_uncached = render_sessions_list(uncached);
    let rendered_cold = render_sessions_list(cold);
    let rendered_warm = render_sessions_list(warm);
    assert_eq!(rendered_cold, rendered_uncached);
    assert_eq!(rendered_warm, rendered_uncached);
    assert!(
        rendered_warm.contains("Saved sessions (100 total; 96 canonical; 4 artifacts):"),
        "{rendered_warm}"
    );
    assert!(rendered_warm.contains("copy-of-0 (") && rendered_warm.contains("artifact)"));
    assert!(rendered_warm.contains("corrupt-1 (") && rendered_warm.contains("0 msgs, invalid)"));
    assert!(rendered_warm.contains("missing-msgs (") && rendered_warm.contains("0 msgs, invalid)"));
    assert!(rendered_warm.contains("trailing (") && rendered_warm.contains("0 msgs, invalid)"));
}

#[cfg(unix)]
#[test]
fn symlinked_snapshot_and_symlinked_cache_are_refused_without_following() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().expect("tempdir");
    let outside = tmp.path().join("outside");
    let home = tmp.path().join("home");
    let sessions_dir = home.join("sessions");
    fs::create_dir_all(&outside).expect("outside dir");
    fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let secret = write_snapshot_file(
        &outside,
        "secret.json",
        r#"{"session_info":{"session_id":"secret"},"messages":[{"role":"user"}]}"#,
    );
    let linked_snap = sessions_dir.join("escape.json");
    symlink(&secret, &linked_snap).expect("symlink snapshot");
    write_snapshot_file(
        &sessions_dir,
        "local.json",
        r#"{"session_info":{"session_id":"local"},"messages":[{"role":"user"}]}"#,
    );

    let direct = super::inspect_snapshot_integrity(&linked_snap);
    assert!(!direct.valid);
    assert!(direct
        .reason
        .as_deref()
        .unwrap_or_default()
        .starts_with("read_failed"));

    let linked_cache_dir = home.join("cache");
    symlink(&outside, &linked_cache_dir).expect("symlink cache dir");
    let cache_path = linked_cache_dir.join("sessions-index.v1");

    let scanned = scan_session_snapshots(&sessions_dir, Some(&cache_path));
    assert_eq!(scanned.len(), 2);
    let esc = scanned
        .iter()
        .find(|e| e.stem == "escape")
        .expect("escape entry");
    assert!(!esc.integrity.valid);
    assert_eq!(esc.integrity.message_count, 0);
    assert!(
        !outside.join("sessions-index.v1").exists(),
        "must never write cache through symlinked cache dir"
    );

    let linked_sessions = home.join("linked-sessions");
    symlink(&outside, &linked_sessions).expect("symlink sessions dir");
    assert!(scan_session_snapshots(&linked_sessions, None).is_empty());
}
