// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::Duration;

use rusqlite::Connection;

use super::super::*;
use super::index_tests::{
    assert_wal_and_integrity, expected_index_set, insert_legacy_row, list_explicit_indexes,
    seed_legacy_db,
};
use super::{req, tg_owner};

struct ReadOnlyGuard {
    path: PathBuf,
}

impl ReadOnlyGuard {
    fn lock(path: &Path) -> Self {
        let mut perms = fs::metadata(path).expect("db metadata").permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).expect("set db readonly");
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl Drop for ReadOnlyGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        if let Ok(meta) = fs::metadata(&self.path) {
            let mut perms = meta.permissions();
            #[expect(
                clippy::permissions_set_readonly_false,
                reason = "Windows tempdir cleanup clears read-only attribute before drop"
            )]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&self.path, perms);
        }
    }
}

fn spawn_holding_writer(
    path: PathBuf,
    writer_ready: Arc<(Mutex<bool>, Condvar)>,
    reader_done: Arc<(Mutex<bool>, Condvar)>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut raw = Connection::open(&path).expect("writer open");
        let tx = raw
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .expect("writer BEGIN IMMEDIATE");
        tx.execute(
            "UPDATE cron_inbox SET preview = 'wip' WHERE run_id = 'r1'",
            [],
        )
        .expect("writer update");
        *writer_ready.0.lock().expect("lock ready") = true;
        writer_ready.1.notify_all();
        let guard = reader_done.0.lock().expect("lock done");
        let (done, _) = reader_done
            .1
            .wait_timeout_while(guard, Duration::from_secs(2), |done| !*done)
            .expect("wait reader");
        assert!(*done, "reader open must not block on active writer lock");
        tx.rollback().expect("rollback uncommitted edit");
    })
}

#[test]
fn reopen_does_not_block_on_active_writer_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("wal-open.db");
    let scope = InboxOwnerScope::from_validated_owner("p1", &CronJobOwner::local_cli(vec![]))
        .expect("scope");
    let mut seed = CronInboxStore::open(&db_path, InboxLimits::default()).expect("init");
    seed.record_delivery(&scope, &req("j1", "r1", "committed"))
        .expect("seed");
    drop(seed);

    let writer_ready = Arc::new((Mutex::new(false), Condvar::new()));
    let reader_done = Arc::new((Mutex::new(false), Condvar::new()));
    let writer = spawn_holding_writer(
        db_path.clone(),
        Arc::clone(&writer_ready),
        Arc::clone(&reader_done),
    );

    let guard = writer_ready.0.lock().expect("lock ready");
    drop(
        writer_ready
            .1
            .wait_while(guard, |ready| !*ready)
            .expect("wait writer"),
    );
    let reader = CronInboxStore::open(&db_path, InboxLimits::default())
        .expect("open must skip write lock when schema is current");
    assert_eq!(reader.unread_count_for_owner(&scope).expect("unread"), 1);
    let items = reader.list_for_owner(&scope, 5).expect("list");
    assert_eq!(items[0].preview, "committed");
    *reader_done.0.lock().expect("lock done") = true;
    reader_done.1.notify_all();
    writer.join().expect("writer join");
}

#[test]
fn concurrent_legacy_db_upgrade_succeeds_across_threads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let legacy_path = dir.path().join("concurrent-legacy.db");
    seed_legacy_db(&legacy_path);
    let gate = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let (path, barrier) = (legacy_path.clone(), Arc::clone(&gate));
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let store = CronInboxStore::open(&path, InboxLimits::default()).expect("upgrade");
            let pending = store.pending_owner_keys_for_profile("p1").expect("pending");
            assert_eq!(pending.len(), 2);
        }));
    }
    for handle in handles {
        handle.join().expect("upgrade worker join");
    }
    assert_eq!(list_explicit_indexes(&legacy_path), expected_index_set());
    assert_wal_and_integrity(&legacy_path);
}

fn assert_readonly_current_reads_work_and_writes_fail(path: &Path, scope: &InboxOwnerScope) {
    let _ro = ReadOnlyGuard::lock(path);
    let mut ro_store = CronInboxStore::open(path, InboxLimits::default()).expect("open readonly");
    assert_eq!(ro_store.unread_count_for_owner(scope).expect("unread"), 1);
    assert_eq!(ro_store.list_for_owner(scope, 5).expect("list").len(), 1);
    assert!(matches!(
        ro_store.record_delivery(scope, &req("j1", "r2", "blocked")),
        Err(InboxError::Sqlite(_))
    ));
}

#[test]
fn readonly_current_and_legacy_dbs_enforce_permissions_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let scope = InboxOwnerScope::from_validated_owner("p1", &CronJobOwner::local_cli(vec![]))
        .expect("scope");

    let wal_path = dir.path().join("ro-wal.db");
    let mut wal_seed = CronInboxStore::open(&wal_path, InboxLimits::default()).expect("seed wal");
    wal_seed
        .record_delivery(&scope, &req("j1", "r1", "readable"))
        .expect("insert");
    drop(wal_seed);
    assert_readonly_current_reads_work_and_writes_fail(&wal_path, &scope);

    let del_path = dir.path().join("ro-delete.db");
    let mut del_seed = CronInboxStore::open(&del_path, InboxLimits::default()).expect("seed del");
    del_seed
        .record_delivery(&scope, &req("j1", "r1", "del"))
        .expect("insert");
    drop(del_seed);
    let raw = Connection::open(&del_path).expect("raw del");
    raw.pragma_update(None, "journal_mode", "DELETE")
        .expect("DELETE mode");
    drop(raw);
    assert_readonly_current_reads_work_and_writes_fail(&del_path, &scope);

    let legacy_path = dir.path().join("ro-legacy.db");
    seed_legacy_db(&legacy_path);
    let _ro = ReadOnlyGuard::lock(&legacy_path);
    assert!(matches!(
        CronInboxStore::open(&legacy_path, InboxLimits::default()),
        Err(InboxError::Sqlite(_))
    ));
}

#[test]
fn failed_delivery_mid_tx_rollback_preserves_pruned_row_and_indexes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("rollback.db");
    let limits = InboxLimits {
        max_preview_bytes: 20,
        max_output_bytes: 40,
        max_rows_per_owner: 2,
        max_bytes_per_owner: 60,
        max_rows_per_profile: 10,
        max_bytes_per_profile: 45,
    };
    let mut store = CronInboxStore::open(&db_path, limits).expect("open");
    let alice =
        InboxOwnerScope::from_validated_owner("p1", &tg_owner("c1", "alice")).expect("alice scope");
    let bob =
        InboxOwnerScope::from_validated_owner("p1", &tg_owner("c2", "bob")).expect("bob scope");

    // Alice holds 2x6 bytes (12 B), Bob holds 20 B (total 32 <= 45).
    let a1 = store
        .record_delivery(&alice, &req("j1", "r1", "aaa"))
        .expect("a1");
    let a2 = store
        .record_delivery(&alice, &req("j1", "r2", "bbb"))
        .expect("a2");
    store
        .record_delivery(&bob, &req("j2", "r1", "0123456789"))
        .expect("b1");

    // Pruning a1 inside tx still leaves 6 + 20 + 30 = 56 > 45; dropping tx must restore a1.
    assert!(matches!(
        store.record_delivery(&alice, &req("j1", "r3", "0123456789abcde")),
        Err(InboxError::ProfileQuotaExceeded)
    ));
    let items = store.list_for_owner(&alice, 10).expect("alice items");
    assert_eq!(
        (items.len(), items[0].id.as_str(), items[1].id.as_str()),
        (2, a2.id.as_str(), a1.id.as_str())
    );
    assert_eq!(store.unread_count_for_owner(&alice).expect("unread"), 2);
    drop(store);
    assert_wal_and_integrity(&db_path);
}

#[test]
fn abandoned_raw_tx_and_dropped_pending_store_recover_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("recover.db");
    drop(CronInboxStore::open(&db_path, InboxLimits::default()).expect("init"));

    {
        let mut raw = Connection::open(&db_path).expect("raw open");
        let tx = raw.transaction().expect("raw tx");
        insert_legacy_row(&tx, "aborted", "local_cli", "r9", "pending", 1);
    }

    let local = InboxOwnerScope::from_validated_owner("p1", &CronJobOwner::local_cli(vec![]))
        .expect("local scope");
    let pending_id = {
        let mut store = CronInboxStore::open(&db_path, InboxLimits::default()).expect("reopen");
        let pending = store.pending_owner_keys_for_profile("p1").expect("pending");
        assert!(pending.is_empty());
        let item = store
            .begin_pending_publication(&local, &req("j3", "r-pend", "ok"))
            .expect("begin pending");
        assert_eq!(store.unread_count_for_owner(&local).expect("hidden"), 0);
        item.id
    };

    let mut recovered = CronInboxStore::open(&db_path, InboxLimits::default()).expect("recover");
    let pending = recovered.pending_owner_keys_for_profile("p1").expect("p1");
    assert_eq!(pending.len(), 1);
    let committed = recovered
        .commit_published_by_id(&local, &pending_id)
        .expect("commit");
    assert!(committed);
    let after = recovered.pending_owner_keys_for_profile("p1").expect("p1");
    assert!(after.is_empty());
    assert_eq!(recovered.unread_count_for_owner(&local).expect("unread"), 1);
    let read = recovered
        .mark_read_for_owner(&local, &pending_id)
        .expect("read");
    assert!(read);
    assert_eq!(recovered.unread_count_for_owner(&local).expect("read"), 0);
    drop(recovered);
    assert_wal_and_integrity(&db_path);
}
