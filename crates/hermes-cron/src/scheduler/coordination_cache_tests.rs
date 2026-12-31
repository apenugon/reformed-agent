// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::sync::Arc;
use std::time::Duration;

use hermes_agent::agent_loop::ToolRegistry;
use hermes_agent::local_policy::CloudEscalationPolicy;
use hermes_core::LlmProvider;
use jiff::{SignedDuration, Timestamp};

use super::*;
use crate::cli_support::MinimalCronLlm;
use crate::persistence::{FileJobPersistence, JobPersistence};
use crate::runner::CronRunner;
use crate::scheduler::CronScheduler;

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().expect("temp dir")).expect("tempdir")
}

fn make_scheduler(persistence: Arc<FileJobPersistence>) -> CronScheduler {
    let llm: Arc<dyn LlmProvider> = Arc::new(MinimalCronLlm);
    let runner = Arc::new(
        CronRunner::new(llm, Arc::new(ToolRegistry::new()))
            .with_provider_rule(CloudEscalationPolicy::Never),
    );
    CronScheduler::new(persistence, runner)
}

fn idle_job(idx: usize) -> CronJob {
    let mut job = CronJob::new("0 0 1 1 *", format!("idle job {idx}"));
    job.next_run = Some(Timestamp::now() + SignedDuration::from_hours(24 * 365));
    job
}

#[tokio::test]
async fn scheduler_idle_ticks_list_and_get_parse_zero_files_for_500_jobs() {
    let dir = tempdir();
    let persistence = Arc::new(FileJobPersistence::with_dir(dir.path().to_path_buf()));
    let jobs: Vec<CronJob> = (0..500).map(idle_job).collect();
    let sample_id = jobs[250].id.clone();
    persistence.save_jobs(&jobs).await.expect("seed 500 jobs");

    tokio::time::sleep(Duration::from_millis(75)).await;
    let scheduler = make_scheduler(Arc::clone(&persistence));
    persistence.reset_parsed_file_count();

    // First load populates both persistence and scheduler snapshot caches.
    scheduler
        .load_persisted_jobs()
        .await
        .expect("initial load_persisted_jobs");
    assert_eq!(persistence.parsed_file_count(), 500);

    // Subsequent idle ticks, list_jobs, and get_job must parse zero files.
    persistence.reset_parsed_file_count();
    for _ in 0..10 {
        assert_eq!(scheduler.tick_due_jobs().await, 0);
    }
    assert_eq!(scheduler.list_jobs().await.len(), 500);
    assert_eq!(
        scheduler.get_job(&sample_id).await.expect("sample").prompt,
        "idle job 250"
    );
    assert_eq!(
        persistence.parsed_file_count(),
        0,
        "unchanged ticks/list/get must perform zero JSON parses"
    );

    // Explicit load_persisted_jobs still validates disk without re-parsing unchanged files.
    scheduler
        .load_persisted_jobs()
        .await
        .expect("explicit reload");
    assert_eq!(persistence.parsed_file_count(), 0);
}

#[tokio::test]
async fn scheduler_cross_process_mutations_invalidate_immediately_and_incrementally() {
    let dir = tempdir();
    let store_a = Arc::new(FileJobPersistence::with_dir(dir.path().to_path_buf()));
    let store_b = Arc::new(FileJobPersistence::with_dir(dir.path().to_path_buf()));

    let jobs: Vec<CronJob> = (0..100).map(idle_job).collect();
    let target_id = jobs[42].id.clone();
    store_a.save_jobs(&jobs).await.expect("seed 100 jobs");
    tokio::time::sleep(Duration::from_millis(75)).await;

    let sched_a = make_scheduler(Arc::clone(&store_a));
    let sched_b = make_scheduler(Arc::clone(&store_b));
    assert_eq!(sched_a.tick_due_jobs().await, 0);
    store_a.reset_parsed_file_count();
    assert_eq!(sched_a.tick_due_jobs().await, 0);
    assert_eq!(store_a.parsed_file_count(), 0);

    // Scheduler B pauses job 42 -> Scheduler A observes pause by parsing only 1 file.
    sched_b.pause_job(&target_id).await.expect("peer pause");
    let observed = sched_a
        .get_job(&target_id)
        .await
        .expect("observed paused job");
    assert_eq!(observed.status, crate::job::JobStatus::Paused);
    assert_eq!(store_a.parsed_file_count(), 1);

    // Scheduler B removes job 42 -> Scheduler A observes removal immediately.
    sched_b.remove_job(&target_id).await.expect("peer remove");
    assert!(sched_a.get_job(&target_id).await.is_none());
    assert_eq!(sched_a.list_jobs().await.len(), 99);
}

#[tokio::test]
async fn scheduler_mixed_idle_and_due_jobs_execute_and_return_to_zero_parse_idle_ticks() {
    let dir = tempdir();
    let persistence = Arc::new(FileJobPersistence::with_dir(dir.path().to_path_buf()));
    let mut jobs: Vec<CronJob> = (0..100).map(idle_job).collect();
    let mut due = CronJob::new("0 0 1 1 *", "due task");
    due.next_run = Some(Timestamp::now() - SignedDuration::from_secs(5));
    let due_id = due.id.clone();
    jobs.push(due);
    persistence.save_jobs(&jobs).await.expect("seed mixed jobs");
    tokio::time::sleep(Duration::from_millis(75)).await;

    let scheduler = make_scheduler(Arc::clone(&persistence));
    assert_eq!(scheduler.tick_due_jobs().await, 1);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(job) = scheduler.get_job(&due_id).await {
                if job.run_count == 1 && job.scheduled_claim.is_none() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("due job completed and persisted");

    tokio::time::sleep(Duration::from_millis(75)).await;
    // One tick settles the completed file's racy flag, then subsequent ticks parse zero files.
    assert_eq!(scheduler.tick_due_jobs().await, 0);
    persistence.reset_parsed_file_count();
    assert_eq!(scheduler.tick_due_jobs().await, 0);
    assert_eq!(persistence.parsed_file_count(), 0);
}

#[tokio::test]
async fn two_schedulers_sharing_one_persistence_arc_stay_coherent() {
    let dir = tempdir();
    let shared = Arc::new(FileJobPersistence::with_dir(dir.path().to_path_buf()));
    let sched_a = make_scheduler(Arc::clone(&shared));
    let sched_b = make_scheduler(Arc::clone(&shared));

    let id = sched_a
        .create_job(idle_job(1))
        .await
        .expect("sched_a create");
    assert!(sched_b.get_job(&id).await.is_some());

    sched_b.pause_job(&id).await.expect("sched_b pause");
    assert_eq!(
        sched_a
            .get_job(&id)
            .await
            .expect("sched_a sees pause")
            .status,
        crate::job::JobStatus::Paused
    );
}

#[tokio::test]
async fn scheduler_recovers_from_corrupt_stamp_and_handles_concurrent_stress() {
    let dir = tempdir();
    let store_a = Arc::new(FileJobPersistence::with_dir(dir.path().to_path_buf()));
    let store_b = Arc::new(FileJobPersistence::with_dir(dir.path().to_path_buf()));
    let sched_a = make_scheduler(Arc::clone(&store_a));
    let sched_b = make_scheduler(Arc::clone(&store_b));

    let id = sched_a
        .create_job(idle_job(0))
        .await
        .expect("create initial");
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(sched_a.tick_due_jobs().await, 0);

    // Corrupting the stamp forces fallback reload without error.
    let stamp = dir.path().join(".scheduler").join("state.rev");
    std::fs::write(&stamp, b"corrupt-stamp").expect("corrupt stamp");
    assert_eq!(sched_a.tick_due_jobs().await, 0);
    assert!(sched_a.get_job(&id).await.is_some());

    // Restore valid stamp via mutation and run concurrent ticks + edits across peers.
    sched_b
        .pause_job(&id)
        .await
        .expect("peer pause restores stamp");
    let mut tasks = Vec::new();
    for worker in 0..4 {
        let s = if worker % 2 == 0 {
            sched_a.clone()
        } else {
            sched_b.clone()
        };
        tasks.push(tokio::spawn(async move {
            for round in 0..5 {
                let created = s
                    .create_job(idle_job(worker * 100 + round))
                    .await
                    .expect("concurrent create");
                assert_eq!(s.tick_due_jobs().await, 0);
                s.pause_job(&created).await.expect("concurrent pause");
                s.resume_job(&created).await.expect("concurrent resume");
                s.remove_job(&created).await.expect("concurrent remove");
            }
        }));
    }
    for task in tasks {
        task.await.expect("worker task finished");
    }
    let final_jobs = sched_a.list_jobs().await;
    assert_eq!(final_jobs.len(), 1);
    assert_eq!(final_jobs[0].id, id);
}

#[tokio::test]
async fn sync_token_registry_handles_cap_eviction_removal_and_blocking_panic() {
    let token = SyncToken {
        store_id: 999_999,
        epoch: 1,
    };
    let mut local_map = HashMap::new();
    record_sync_token_in_map(&mut local_map, 1, Some(token), 1, 1);
    record_sync_token_in_map(&mut local_map, 2, Some(token), 1, 1);
    assert_eq!(local_map.len(), 1);
    assert!(local_map.contains_key(&2));
    record_sync_token_in_map(&mut local_map, 2, None, 0, 1);
    assert!(local_map.is_empty());

    let err = run_blocking_lock(|| -> Result<(), CronError> {
        panic!("simulated lock task panic");
    })
    .await
    .expect_err("panic must map to CronError::Persistence");
    assert!(matches!(err, CronError::Persistence(_)));
}
