// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::time::{Duration, UNIX_EPOCH};

use super::file_cache::{
    is_racy_mtime, read_stamp_sync, regular_file_metadata, run_blocking_io, StampRead,
    SCHEDULER_DIR, STAMP_FILE, STAMP_LEN, STAMP_MAGIC,
};
use super::{CronJob, CronPersistenceError, FileJobPersistence, JobPersistence, JobSyncOutcome};

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().expect("temp dir")).expect("tempdir")
}

fn stamp_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join(SCHEDULER_DIR).join(STAMP_FILE)
}

async fn wait_past_high_res_racy_window() {
    tokio::time::sleep(Duration::from_millis(75)).await;
}

fn assert_no_tmp_files(dir: &std::path::Path) {
    if !dir.exists() {
        return;
    }
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let name = entry.expect("entry").file_name();
        assert!(
            !name.to_string_lossy().ends_with(".tmp"),
            "leftover temp file in {}: {:?}",
            dir.display(),
            name
        );
    }
}

#[test]
fn is_racy_mtime_handles_missing_future_coarse_and_high_res_timestamps() {
    let now = UNIX_EPOCH + Duration::new(1_700_000_000, 500_000_000);
    assert!(is_racy_mtime(None, now), "missing mtime must be racy");
    assert!(
        is_racy_mtime(Some(now + Duration::from_secs(1)), now),
        "future mtime must be racy"
    );

    let coarse_recent = UNIX_EPOCH + Duration::new(1_699_999_999, 0);
    let coarse_old = UNIX_EPOCH + Duration::new(1_699_999_997, 0);
    assert!(
        is_racy_mtime(Some(coarse_recent), now),
        "coarse 1s mtime inside 2s window must be racy"
    );
    assert!(
        !is_racy_mtime(Some(coarse_old), now),
        "coarse 1s mtime older than 2s must not be racy"
    );

    let hires_recent = now - Duration::from_millis(10);
    let hires_old = now - Duration::from_millis(100);
    assert!(
        is_racy_mtime(Some(hires_recent), now),
        "high-res mtime inside 50ms window must be racy"
    );
    assert!(
        !is_racy_mtime(Some(hires_old), now),
        "high-res mtime older than 50ms must not be racy"
    );
}

#[tokio::test]
async fn unchanged_sync_and_load_skip_disk_json_parsing_for_500_jobs() {
    let dir = tempdir();
    let store = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let jobs: Vec<CronJob> = (0..500)
        .map(|i| CronJob::new("0 9 * * *", format!("idle job {i}")))
        .collect();
    store.save_jobs(&jobs).await.expect("bulk save 500 jobs");

    wait_past_high_res_racy_window().await;
    store.reset_parsed_file_count();

    let JobSyncOutcome::Reloaded {
        jobs: first,
        token: first_token,
    } = store.sync_jobs(None).await.expect("cold sync")
    else {
        panic!("cold sync must return Reloaded");
    };
    assert_eq!(first.len(), 500);
    assert!(first_token.is_some());
    assert_eq!(store.parsed_file_count(), 500);

    store.reset_parsed_file_count();
    let second = store
        .sync_jobs(first_token)
        .await
        .expect("warm unchanged sync");
    assert!(matches!(second, JobSyncOutcome::Unchanged));
    assert_eq!(
        store.parsed_file_count(),
        0,
        "unchanged sync must parse zero JSON files"
    );

    let reloaded = store.load_jobs().await.expect("warm load_jobs");
    assert_eq!(reloaded.len(), 500);
    assert_eq!(
        store.parsed_file_count(),
        0,
        "unchanged load_jobs must reuse cached parsed jobs"
    );
}

#[tokio::test]
async fn cross_process_single_job_edit_only_reparses_the_changed_file() {
    let dir = tempdir();
    let proc_a = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let proc_b = FileJobPersistence::with_dir(dir.path().to_path_buf());

    let mut jobs: Vec<CronJob> = (0..50)
        .map(|i| CronJob::new("0 9 * * *", format!("job {i}")))
        .collect();
    proc_a.save_jobs(&jobs).await.expect("seed 50 jobs");
    wait_past_high_res_racy_window().await;

    let JobSyncOutcome::Reloaded { token, .. } = proc_a.sync_jobs(None).await.expect("warm proc_a")
    else {
        panic!("expected Reloaded");
    };
    proc_a.reset_parsed_file_count();

    // Another process updates 1 job.
    jobs[7].prompt = "updated by peer process".into();
    proc_b.save_job(&jobs[7]).await.expect("peer save_job");

    let JobSyncOutcome::Reloaded {
        jobs: after_edit,
        token: token2,
    } = proc_a.sync_jobs(token).await.expect("sync after peer edit")
    else {
        panic!("peer edit must invalidate sync token");
    };
    assert_ne!(token, token2);
    assert_eq!(
        proc_a.parsed_file_count(),
        1,
        "only the single modified job file should be re-parsed"
    );
    let updated = after_edit
        .iter()
        .find(|j| j.id == jobs[7].id)
        .expect("updated job present");
    assert_eq!(updated.prompt, "updated by peer process");

    // Another process adds 1 job and deletes 1 job.
    wait_past_high_res_racy_window().await;
    // Age out the racy flag on job 7 once.
    let _ = proc_a.sync_jobs(token2).await.expect("age out racy");
    proc_a.reset_parsed_file_count();

    let added = CronJob::new("0 10 * * *", "peer added");
    proc_b.save_job(&added).await.expect("peer add");
    proc_b.delete_job(&jobs[0].id).await.expect("peer delete");

    let JobSyncOutcome::Reloaded {
        jobs: after_add_del,
        ..
    } = proc_a
        .sync_jobs(token2)
        .await
        .expect("sync after peer add/delete")
    else {
        panic!("peer add/delete must invalidate");
    };
    assert_eq!(after_add_del.len(), 50);
    assert!(after_add_del.iter().any(|j| j.id == added.id));
    assert!(after_add_del.iter().all(|j| j.id != jobs[0].id));
    assert_eq!(
        proc_a.parsed_file_count(),
        1,
        "only the newly added file should be parsed"
    );
}

#[tokio::test]
async fn external_in_place_edit_same_length_detected_immediately_and_after_racy_window() {
    let dir = tempdir();
    let store = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let job = CronJob::new("0 9 * * *", "prompt-AAAA");
    store.save_job(&job).await.expect("save initial");
    let loaded = store.load_jobs().await.expect("warm cache");
    assert_eq!(loaded[0].prompt, "prompt-AAAA");

    // 1. Immediate same-length in-place overwrite within the racy window.
    let path = dir.path().join(format!("{}.json", job.id));
    let raw = std::fs::read_to_string(&path).expect("read raw");
    let edited_same_len = raw.replace("prompt-AAAA", "prompt-BBBB");
    assert_eq!(raw.len(), edited_same_len.len());
    std::fs::write(&path, &edited_same_len).expect("in-place write 1");

    let after_immediate = store.load_jobs().await.expect("load after immediate edit");
    assert_eq!(after_immediate[0].prompt, "prompt-BBBB");

    // 2. Wait past racy window so entry becomes non-racy, then overwrite in place
    //    with the exact same byte length (NTFS does not bump parent dir mtime).
    wait_past_high_res_racy_window().await;
    let settled = store.load_jobs().await.expect("settle non-racy");
    assert_eq!(settled[0].prompt, "prompt-BBBB");
    store.reset_parsed_file_count();
    assert_eq!(
        store.load_jobs().await.expect("cached hit")[0].prompt,
        "prompt-BBBB"
    );
    assert_eq!(store.parsed_file_count(), 0);

    let edited_again = edited_same_len.replace("prompt-BBBB", "prompt-CCCC");
    assert_eq!(edited_same_len.len(), edited_again.len());
    std::fs::write(&path, &edited_again).expect("in-place write 2");

    let after_delayed = store.load_jobs().await.expect("load after delayed edit");
    assert_eq!(after_delayed[0].prompt, "prompt-CCCC");
    assert_eq!(store.parsed_file_count(), 1);
}

#[tokio::test]
async fn external_add_and_delete_detected_without_stamp_change() {
    let dir = tempdir();
    let store = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let first = CronJob::new("0 9 * * *", "first");
    store.save_job(&first).await.expect("save first");
    wait_past_high_res_racy_window().await;
    let _ = store.load_jobs().await.expect("warm");

    // External add without touching state.rev.
    let external = CronJob::new("0 10 * * *", "external");
    let ext_path = dir.path().join(format!("{}.json", external.id));
    std::fs::write(
        &ext_path,
        serde_json::to_string_pretty(&external).expect("json"),
    )
    .expect("external write");
    let loaded = store.load_jobs().await.expect("detect external add");
    assert_eq!(loaded.len(), 2);

    // External delete without touching state.rev.
    std::fs::remove_file(&ext_path).expect("external delete");
    let after_del = store.load_jobs().await.expect("detect external delete");
    assert_eq!(after_del.len(), 1);
    assert_eq!(after_del[0].id, first.id);
}

#[tokio::test]
async fn corrupt_unreadable_and_missing_stamp_fall_back_gracefully() {
    let dir = tempdir();
    let store = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let job = CronJob::new("0 9 * * *", "resilient");
    store.save_job(&job).await.expect("save job");
    wait_past_high_res_racy_window().await;
    let _ = store.load_jobs().await.expect("warm");

    // 1. Corrupt stamp (bad magic / truncated bytes).
    let stamp = stamp_path(dir.path());
    std::fs::write(&stamp, b"corrupt").expect("write corrupt stamp");
    assert_eq!(read_stamp_sync(dir.path()), StampRead::Corrupt);
    store.reset_parsed_file_count();
    let JobSyncOutcome::Reloaded { jobs, token } = store.sync_jobs(None).await.expect("fallback")
    else {
        panic!("corrupt stamp must return Reloaded");
    };
    assert_eq!(jobs, std::slice::from_ref(&job));
    assert!(token.is_none());
    assert_eq!(store.parsed_file_count(), 1);
    assert_eq!(
        store.load_jobs().await.expect("load_jobs with corrupt"),
        std::slice::from_ref(&job)
    );

    // 2. Unreadable stamp (replaced by a directory).
    std::fs::remove_file(&stamp).expect("rm stamp");
    std::fs::create_dir(&stamp).expect("dir blocking stamp");
    assert_eq!(read_stamp_sync(dir.path()), StampRead::Corrupt);
    assert_eq!(
        store.load_jobs().await.expect("dir stamp fallback"),
        std::slice::from_ref(&job)
    );
    // save_job and delete_job still succeed when stamp update fails and clean up .tmp.
    let job2 = CronJob::new("0 10 * * *", "saved despite bad stamp");
    store
        .save_job(&job2)
        .await
        .expect("save succeeds despite bad stamp");
    assert_no_tmp_files(&dir.path().join(SCHEDULER_DIR));
    store
        .delete_job(&job2.id)
        .await
        .expect("delete succeeds despite bad stamp");
    assert_no_tmp_files(&dir.path().join(SCHEDULER_DIR));
    std::fs::remove_dir(&stamp).expect("remove blocking dir");

    // 3. Re-warm with valid stamp, then remove stamp file (Missing after Valid).
    store.save_job(&job).await.expect("restore valid stamp");
    wait_past_high_res_racy_window().await;
    let _ = store.load_jobs().await.expect("warm with valid stamp");
    std::fs::remove_file(&stamp).expect("delete stamp");
    assert_eq!(read_stamp_sync(dir.path()), StampRead::Missing);
    store.reset_parsed_file_count();
    assert_eq!(
        store.load_jobs().await.expect("missing stamp fallback"),
        std::slice::from_ref(&job)
    );
    assert_eq!(store.parsed_file_count(), 1);

    // 4. Subsequent read on stamp-less legacy directory still uses incremental cache!
    wait_past_high_res_racy_window().await;
    let _ = store.load_jobs().await.expect("settle stamp-less");
    store.reset_parsed_file_count();
    assert_eq!(store.load_jobs().await.expect("cached stamp-less"), [job]);
    assert_eq!(store.parsed_file_count(), 0);
}

#[tokio::test]
async fn stamp_change_with_unchanged_file_metadata_triggers_safety_net_full_reload() {
    let dir = tempdir();
    let store = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let job = CronJob::new("0 9 * * *", "safety net");
    store.save_job(&job).await.expect("save job");
    wait_past_high_res_racy_window().await;
    let _ = store.load_jobs().await.expect("warm cache");
    store.reset_parsed_file_count();
    let _ = store.load_jobs().await.expect("confirm warm hit");
    assert_eq!(store.parsed_file_count(), 0);

    // Overwrite state.rev with a new valid token without touching the job file.
    let mut forged = [0u8; STAMP_LEN];
    forged[..4].copy_from_slice(&STAMP_MAGIC);
    forged[4..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    std::fs::write(stamp_path(dir.path()), forged).expect("write forged stamp");

    let loaded = store.load_jobs().await.expect("safety net reload");
    assert_eq!(loaded, [job]);
    assert_eq!(
        store.parsed_file_count(),
        1,
        "stamp change with zero metadata diffs must force a full reload"
    );
}

#[tokio::test]
async fn failed_writes_deletes_and_corrupt_files_never_leave_stale_cache_or_tmp_files() {
    let dir = tempdir();
    let store = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let good = CronJob::new("0 9 * * *", "good job");
    store.save_job(&good).await.expect("save good");
    wait_past_high_res_racy_window().await;
    let _ = store.load_jobs().await.expect("warm");

    // 1. Failing save_job (target path is a directory) cleans up .tmp and keeps good job intact.
    let mut blocked = CronJob::new("0 9 * * *", "blocked");
    blocked.id = "blocked-dir".into();
    let blocked_path = dir.path().join("blocked-dir.json");
    std::fs::create_dir(&blocked_path).expect("blocking dir");
    assert!(matches!(
        store.save_job(&blocked).await,
        Err(CronPersistenceError::Io(_))
    ));
    assert_no_tmp_files(dir.path());

    // 2. Failing delete_job (target path is a directory) returns Io error.
    assert!(matches!(
        store.delete_job("blocked-dir").await,
        Err(CronPersistenceError::Io(_))
    ));
    // Loading while a directory masquerades as *.json must also fail.
    assert!(matches!(
        store.load_jobs().await,
        Err(CronPersistenceError::Io(_))
    ));
    std::fs::remove_dir(&blocked_path).expect("cleanup blocking dir");
    assert_eq!(
        store.load_jobs().await.expect("recovered load"),
        std::slice::from_ref(&good)
    );

    // 3. Corrupt JSON causes error on every subsequent read until repaired.
    let bad_path = dir.path().join("broken.json");
    std::fs::write(&bad_path, "{broken").expect("write corrupt");
    assert!(matches!(
        store.load_jobs().await,
        Err(CronPersistenceError::Corrupted(_))
    ));
    assert!(matches!(
        store.load_jobs().await,
        Err(CronPersistenceError::Corrupted(_))
    ));
    std::fs::remove_file(&bad_path).expect("remove corrupt");
    assert_eq!(store.load_jobs().await.expect("repaired"), [good]);
}

#[tokio::test]
async fn direct_mutations_after_peer_write_or_external_file_reconcile_cache() {
    let dir = tempdir();
    let store_a = FileJobPersistence::with_dir(dir.path().to_path_buf());
    let store_b = FileJobPersistence::with_dir(dir.path().to_path_buf());

    let j1 = CronJob::new("0 9 * * *", "j1");
    let j2 = CronJob::new("0 10 * * *", "j2");
    let j3 = CronJob::new("0 11 * * *", "j3");
    store_a.save_job(&j1).await.expect("save j1");
    let _ = store_a.load_jobs().await.expect("warm store_a");

    // Peer writes j2 behind store_a's back; store_a then saves j3 without reloading first.
    store_b.save_job(&j2).await.expect("peer save j2");
    store_a.save_job(&j3).await.expect("direct save j3");
    let all = store_a.load_jobs().await.expect("load all three");
    assert_eq!(all.len(), 3);

    // Peer saves a 4th job, then store_a deletes j1 directly (prev_matches == false).
    let j4 = CronJob::new("0 12 * * *", "j4");
    store_b.save_job(&j4).await.expect("peer save j4");
    store_a.delete_job(&j1.id).await.expect("direct delete j1");
    let remaining = store_a.load_jobs().await.expect("load remaining");
    assert_eq!(remaining.len(), 3);
    assert!(remaining.iter().any(|j| j.id == j4.id));

    // External file added without touching stamp, then deleted via delete_job
    // while not present in store_a's cached map.
    let ext = CronJob::new("0 13 * * *", "external");
    std::fs::write(
        dir.path().join(format!("{}.json", ext.id)),
        serde_json::to_string_pretty(&ext).expect("json"),
    )
    .expect("write ext");
    store_a
        .delete_job(&ext.id)
        .await
        .expect("delete uncached ext");
    assert_eq!(store_a.load_jobs().await.expect("reconciled").len(), 3);

    // Delete already-cached job cleanly updates cache in place.
    store_a.delete_job(&j2.id).await.expect("delete cached j2");
    assert_eq!(store_a.load_jobs().await.expect("after delete j2").len(), 2);

    // save_job on an existing warmed cache updates in place cleanly.
    let mut j3_updated = j3.clone();
    j3_updated.prompt = "j3 updated".into();
    store_a
        .save_job(&j3_updated)
        .await
        .expect("save updated j3");
    let loaded = store_a.load_jobs().await.expect("load updated j3");
    assert!(loaded.iter().any(|j| j.prompt == "j3 updated"));
}

#[tokio::test]
async fn regular_file_metadata_and_run_blocking_io_cover_edge_paths() {
    let dir = tempdir();
    assert!(regular_file_metadata(&dir.path().join("does-not-exist.json")).is_none());

    let panicked = run_blocking_io(|| -> Result<(), CronPersistenceError> {
        panic!("simulated blocking task failure");
    })
    .await
    .expect_err("panic must surface as Io error");
    assert!(matches!(panicked, CronPersistenceError::Io(_)));
}
