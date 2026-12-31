// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Coordination between independent CLI, app and gateway schedulers.
//! Lock the local map before the store. Never wait for a run lease under either.
use super::{is_valid_context_job_ref, CronError, CronJob, JobPersistence};
use crate::persistence::{JobSyncOutcome, SyncToken};
use hermes_core::sync::MutexExt;
use std::collections::{HashMap, HashSet};
use std::fs::{File, TryLockError};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{Mutex, MutexGuard};

pub(super) type Running = Arc<StdMutex<HashSet<String>>>;
type Jobs = HashMap<String, CronJob>;

const MAX_TRACKED_SNAPSHOTS: usize = 512;

#[derive(Clone, Copy)]
struct SyncedSnapshot {
    token: SyncToken,
    job_count: usize,
}

static SYNCED_SNAPSHOTS: Mutex<Option<HashMap<usize, SyncedSnapshot>>> = Mutex::const_new(None);

async fn known_sync_token(jobs_key: usize, current_len: usize) -> Option<SyncToken> {
    let guard = SYNCED_SNAPSHOTS.lock().await;
    let entry = guard.as_ref()?.get(&jobs_key)?;
    (entry.job_count == current_len).then_some(entry.token)
}

fn record_sync_token_in_map(
    map: &mut HashMap<usize, SyncedSnapshot>,
    jobs_key: usize,
    token: Option<SyncToken>,
    job_count: usize,
    cap: usize,
) {
    match token {
        Some(token) => {
            if map.len() >= cap && !map.contains_key(&jobs_key) {
                map.clear();
            }
            map.insert(jobs_key, SyncedSnapshot { token, job_count });
        }
        None => {
            map.remove(&jobs_key);
        }
    }
}

async fn record_sync_token(jobs_key: usize, token: Option<SyncToken>, job_count: usize) {
    let mut guard = SYNCED_SNAPSHOTS.lock().await;
    let map = guard.get_or_insert_with(HashMap::new);
    record_sync_token_in_map(map, jobs_key, token, job_count, MAX_TRACKED_SNAPSHOTS);
}

pub(super) struct Snapshot<'a> {
    jobs: MutexGuard<'a, Jobs>,
    _store: Option<File>,
}

impl Deref for Snapshot<'_> {
    type Target = Jobs;
    fn deref(&self) -> &Jobs {
        &self.jobs
    }
}
impl DerefMut for Snapshot<'_> {
    fn deref_mut(&mut self) -> &mut Jobs {
        &mut self.jobs
    }
}

fn storage_error(e: impl std::fmt::Display) -> CronError {
    CronError::Persistence(e.to_string())
}

fn open_lock_sync(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
}

async fn run_blocking_lock<T, F>(op: F) -> Result<T, CronError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CronError> + Send + 'static,
{
    tokio::task::spawn_blocking(op)
        .await
        .map_err(storage_error)?
}

async fn open_lock(path: &Path) -> Result<File, CronError> {
    let path = path.to_path_buf();
    run_blocking_lock(move || open_lock_sync(&path).map_err(storage_error)).await
}

// Contention is expected. Any other OS error must stop the operation.
fn lock_acquired(result: Result<(), TryLockError>) -> Result<bool, CronError> {
    match result {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(err)) => Err(storage_error(err)),
    }
}

fn open_and_try_lock_sync(dir: &Path, path: &Path) -> Result<(File, bool), CronError> {
    let file = match open_lock_sync(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(storage_error)?;
            open_lock_sync(path).map_err(storage_error)?
        }
        Err(err) => return Err(storage_error(err)),
    };
    let locked = lock_acquired(file.try_lock())?;
    Ok((file, locked))
}

async fn lock_file(dir: &Path, name: &str) -> Result<File, CronError> {
    let dir = dir.to_path_buf();
    let path = dir.join(name);
    let (file, locked) = run_blocking_lock(move || open_and_try_lock_sync(&dir, &path)).await?;
    if !locked {
        while !lock_acquired(file.try_lock())? {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    Ok(file)
}

pub(super) async fn store_lock(
    store: &dyn JobPersistence,
    name: &str,
) -> Result<Option<File>, CronError> {
    let Some(dir) = store.coordination_dir() else {
        return Ok(None);
    };
    lock_file(&dir, name).await.map(Some)
}

pub(super) async fn save_revision(
    store: &dyn JobPersistence,
    job: &mut CronJob,
) -> Result<(), CronError> {
    job.revision = job
        .revision
        .checked_add(1)
        .ok_or_else(|| storage_error("job revision overflow"))?;
    store.save_job(job).await.map_err(storage_error)
}

pub(super) async fn snapshot<'a>(
    jobs: &'a Mutex<Jobs>,
    store: &dyn JobPersistence,
    load: bool,
) -> Result<Snapshot<'a>, CronError> {
    let jobs_key = std::ptr::from_ref(jobs) as usize;
    let mut jobs = jobs.lock().await;
    // Only the short storage transaction has a deadline. A provider waiting
    // behind a slow reconcile must still apply the latest durable snapshot.
    let lock = tokio::time::timeout(Duration::from_secs(10), store_lock(store, "store.lock"))
        .await
        .map_err(|_| storage_error("timed out waiting for cron store.lock"))??;
    if load || lock.is_some() {
        let known = if load {
            None
        } else {
            known_sync_token(jobs_key, jobs.len()).await
        };
        match store.sync_jobs(known).await.map_err(storage_error)? {
            JobSyncOutcome::Unchanged => {}
            JobSyncOutcome::Reloaded {
                jobs: records,
                token,
            } => {
                *jobs = records.into_iter().map(|j| (j.id.clone(), j)).collect();
                record_sync_token(jobs_key, token, jobs.len()).await;
            }
        }
    }
    Ok(Snapshot { jobs, _store: lock })
}

/// Both the local reservation and the OS lock follow the execution future, even on cancellation.
pub(super) struct RunLease {
    running: Running,
    id: String,
    _file: Option<File>,
}

impl Drop for RunLease {
    fn drop(&mut self) {
        self.running.lock_or_recover().remove(&self.id);
    }
}

impl RunLease {
    pub(super) async fn claim(
        running: &Running,
        store: &dyn JobPersistence,
        id: &str,
    ) -> Result<Option<Self>, CronError> {
        let file = if let Some(dir) = store.coordination_dir() {
            if !is_valid_context_job_ref(id) {
                return Err(CronError::InvalidJob("invalid cron job identifier".into()));
            }
            let file = open_lock(&dir.join(format!("job-{id}.lock"))).await?;
            if !lock_acquired(file.try_lock())? {
                return Ok(None);
            }
            Some(file)
        } else {
            None
        };
        if !running.lock_or_recover().insert(id.to_owned()) {
            return Ok(None);
        }
        Ok(Some(Self {
            running: running.clone(),
            id: id.to_owned(),
            _file: file,
        }))
    }

    pub(super) async fn scheduled(
        running: &Running,
        store: &dyn JobPersistence,
        job: &mut CronJob,
    ) -> Result<Option<Self>, CronError> {
        let Some(lease) = Self::claim(running, store, &job.id).await? else {
            return Ok(None);
        };
        if lease._file.is_some() {
            // A free lease plus a persisted claim means the last process stopped
            // before recording the result. Do not repeat a possible external effect.
            let mut next = job.clone();
            let interrupted = next
                .scheduled_claim
                .is_some_and(|due| Some(due) == next.next_run);
            if interrupted {
                // Recovery needs this claim to distinguish a later edit from the failed run.
                next.mark_failed();
            } else {
                // A changed next_run denotes a separately scheduled occurrence.
                next.scheduled_claim = Some(next.next_run.ok_or_else(|| {
                    CronError::InvalidJob("scheduled job has no next run".into())
                })?);
            }
            save_revision(store, &mut next).await?;
            *job = next;
            if interrupted {
                tracing::warn!(job_id=%job.id, "interrupted scheduled run needs manual review");
                return Ok(None);
            }
        }
        Ok(Some(lease))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_failure_is_not_reported_as_a_busy_lease() {
        let err = std::io::Error::other("lock unavailable");
        assert!(matches!(
            lock_acquired(Err(TryLockError::Error(err))),
            Err(CronError::Persistence(message)) if message == "lock unavailable"
        ));
    }

    #[test]
    fn run_lease_drop_releases_running_reservation() {
        let running: Running = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        running.lock().unwrap().insert("job-drop".into());
        {
            let _lease = RunLease {
                running: Arc::clone(&running),
                id: "job-drop".into(),
                _file: None,
            };
        }
        assert!(!running.lock().unwrap().contains("job-drop"));
    }
}

#[cfg(test)]
#[path = "coordination_cache_tests.rs"]
mod cache_tests;
