// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Job persistence layer for the cron scheduler.
//!
//! Provides a trait for persisting cron jobs and a file-based implementation
//! that stores jobs as JSON files in `~/.hermes/cron/`.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use rusqlite::TransactionBehavior;
#[cfg(any(unix, test))]
use tokio::fs;
use tokio::sync::Mutex;

use crate::job::CronJob;

mod file_cache;
mod read_only;
mod sqlite_hardening;

use file_cache::{
    delete_job_sync, next_store_id, refresh_cache_sync, run_blocking_io, save_job_sync,
    save_jobs_sync, JobCache, ParseMeter, RefreshSync, SCHEDULER_DIR,
};
pub use read_only::{read_jobs, JobFiles};

/// Opaque cache synchronization token returned by [`JobPersistence::sync_jobs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncToken {
    pub(crate) store_id: u64,
    pub(crate) epoch: u64,
}

/// Result of synchronizing a caller's cached job map with durable storage.
#[derive(Debug)]
pub enum JobSyncOutcome {
    /// The caller's map already matches the latest persisted jobs.
    Unchanged,
    /// Storage changed (or incremental sync is unsupported); replace the
    /// caller's map with `jobs` and retain `token` for the next sync.
    Reloaded {
        jobs: Vec<CronJob>,
        token: Option<SyncToken>,
    },
}

// ---------------------------------------------------------------------------
// JobPersistence trait
// ---------------------------------------------------------------------------

/// Trait for persisting cron job state.
#[async_trait]
pub trait JobPersistence: Send + Sync {
    /// Stable sibling locks for independent schedulers sharing this store.
    /// Purely in-memory implementations only need the scheduler's own mutex.
    fn coordination_dir(&self) -> Option<PathBuf> {
        None
    }

    /// Save all jobs (bulk replace).
    async fn save_jobs(&self, jobs: &[CronJob]) -> Result<(), CronPersistenceError>;

    /// Load all persisted jobs.
    async fn load_jobs(&self) -> Result<Vec<CronJob>, CronPersistenceError>;

    /// Synchronize a caller's in-memory job snapshot with durable storage.
    ///
    /// Implementations that cache parsed job records may validate disk state
    /// without re-reading unchanged files and return [`JobSyncOutcome::Unchanged`]
    /// when `known_token` already matches the current state.
    async fn sync_jobs(
        &self,
        _known_token: Option<SyncToken>,
    ) -> Result<JobSyncOutcome, CronPersistenceError> {
        Ok(JobSyncOutcome::Reloaded {
            jobs: self.load_jobs().await?,
            token: None,
        })
    }

    /// Save or update a single job.
    async fn save_job(&self, job: &CronJob) -> Result<(), CronPersistenceError>;

    /// Delete a single job by ID.
    async fn delete_job(&self, id: &str) -> Result<(), CronPersistenceError>;
}

// ---------------------------------------------------------------------------
// CronPersistenceError
// ---------------------------------------------------------------------------

/// Errors that can occur during persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum CronPersistenceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Corrupted persistence data: {0}")]
    Corrupted(String),

    #[error("SQLite error: {0}")]
    Sqlite(String),
}

impl From<rusqlite::Error> for CronPersistenceError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// FileJobPersistence
// ---------------------------------------------------------------------------

/// File-based job persistence. Stores each job as a JSON file in `data_dir`.
///
/// Directory structure:
/// ```text
/// data_dir/
///   <job-id>.json
///   <job-id>.json
/// ```
#[derive(Debug, Clone)]
pub struct FileJobPersistence {
    data_dir: PathBuf,
    store_id: u64,
    cache: Arc<Mutex<Option<JobCache>>>,
    parse_meter: ParseMeter,
}

impl FileJobPersistence {
    /// Create a new file persistence instance using the default data directory.
    ///
    /// The default location is determined by the `directories` crate:
    /// - macOS: `~/Library/Application Support/hermes/cron/`
    /// - Linux: `~/.local/share/hermes/cron/`
    /// - Windows: `C:\Users\{User}\AppData\Roaming\hermes\cron\`
    pub fn new() -> Self {
        Self::with_dir(default_data_dir())
    }

    /// Create a file persistence instance with a custom data directory.
    pub fn with_dir(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            store_id: next_store_id(),
            cache: Arc::new(Mutex::new(None)),
            parse_meter: ParseMeter::new(),
        }
    }

    /// Return the data directory path.
    pub fn data_dir(&self) -> &PathBuf {
        &self.data_dir
    }

    /// Return the file path for a given job ID.
    #[cfg(all(unix, test))]
    fn job_path(&self, id: &str) -> PathBuf {
        self.data_dir.join(format!("{}.json", id))
    }

    #[cfg(test)]
    pub(crate) fn parsed_file_count(&self) -> u64 {
        self.parse_meter.count()
    }

    #[cfg(test)]
    pub(crate) fn reset_parsed_file_count(&self) {
        self.parse_meter.reset();
    }

    async fn run_refresh(
        &self,
        guard: &mut Option<JobCache>,
    ) -> Result<RefreshSync, CronPersistenceError> {
        let existing = guard.take();
        let data_dir = self.data_dir.clone();
        let meter = self.parse_meter.clone();
        run_blocking_io(move || refresh_cache_sync(&data_dir, existing, &meter)).await
    }
}

#[cfg(unix)]
enum OwnerOnlyKind {
    Dir,
    File,
}

#[cfg(unix)]
fn owner_only_permissions(kind: OwnerOnlyKind) -> std::fs::Permissions {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    let mode = match kind {
        OwnerOnlyKind::Dir => 0o700,
        OwnerOnlyKind::File => 0o600,
    };
    Permissions::from_mode(mode)
}

#[cfg(unix)]
fn secure_owner_only_sync(path: &Path, kind: OwnerOnlyKind) -> io::Result<()> {
    if path.try_exists().unwrap_or(false) {
        std::fs::set_permissions(path, owner_only_permissions(kind))?;
    }
    Ok(())
}

#[cfg(unix)]
fn secure_dir_sync(path: &Path) -> io::Result<()> {
    secure_owner_only_sync(path, OwnerOnlyKind::Dir)
}

#[cfg(not(unix))]
fn secure_dir_sync(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn secure_file_sync(path: &Path) -> io::Result<()> {
    secure_owner_only_sync(path, OwnerOnlyKind::File)
}

#[cfg(not(unix))]
fn secure_file_sync(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(all(unix, test))]
async fn secure_owner_only(path: &Path, kind: OwnerOnlyKind) -> io::Result<()> {
    if fs::try_exists(path).await.unwrap_or(false) {
        fs::set_permissions(path, owner_only_permissions(kind)).await?;
    }
    Ok(())
}

#[cfg(all(unix, test))]
async fn secure_dir(path: &Path) -> io::Result<()> {
    secure_owner_only(path, OwnerOnlyKind::Dir).await
}

#[cfg(all(not(unix), test))]
async fn secure_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(all(unix, test))]
async fn secure_file(path: &Path) -> io::Result<()> {
    secure_owner_only(path, OwnerOnlyKind::File).await
}

#[cfg(all(not(unix), test))]
async fn secure_file(_path: &Path) -> io::Result<()> {
    Ok(())
}

impl Default for FileJobPersistence {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl JobPersistence for FileJobPersistence {
    fn coordination_dir(&self) -> Option<PathBuf> {
        Some(self.data_dir.join(SCHEDULER_DIR))
    }

    async fn save_jobs(&self, jobs: &[CronJob]) -> Result<(), CronPersistenceError> {
        for job in jobs {
            check_job_name(&job.id)?;
        }
        let mut serialized = Vec::with_capacity(jobs.len());
        for job in jobs {
            serialized.push((job.id.clone(), serde_json::to_string_pretty(job)?));
        }
        let mut guard = self.cache.lock().await;
        *guard = None;
        let data_dir = self.data_dir.clone();
        run_blocking_io(move || save_jobs_sync(&data_dir, &serialized)).await
    }

    async fn load_jobs(&self) -> Result<Vec<CronJob>, CronPersistenceError> {
        let mut guard = self.cache.lock().await;
        match self.run_refresh(&mut guard).await? {
            RefreshSync::Cached(cache) => {
                let jobs = cache.clone_jobs();
                *guard = Some(cache);
                Ok(jobs)
            }
            RefreshSync::Uncached(jobs) => Ok(jobs),
        }
    }

    async fn sync_jobs(
        &self,
        known_token: Option<SyncToken>,
    ) -> Result<JobSyncOutcome, CronPersistenceError> {
        let mut guard = self.cache.lock().await;
        match self.run_refresh(&mut guard).await? {
            RefreshSync::Cached(cache) => {
                let token = SyncToken {
                    store_id: self.store_id,
                    epoch: cache.epoch(),
                };
                let outcome = if known_token == Some(token) {
                    JobSyncOutcome::Unchanged
                } else {
                    JobSyncOutcome::Reloaded {
                        jobs: cache.clone_jobs(),
                        token: Some(token),
                    }
                };
                *guard = Some(cache);
                Ok(outcome)
            }
            RefreshSync::Uncached(jobs) => Ok(JobSyncOutcome::Reloaded { jobs, token: None }),
        }
    }

    async fn save_job(&self, job: &CronJob) -> Result<(), CronPersistenceError> {
        check_job_name(&job.id)?;
        let contents = serde_json::to_string_pretty(job)?;
        let mut guard = self.cache.lock().await;
        let existing = guard.take();
        let data_dir = self.data_dir.clone();
        let job_clone = job.clone();
        *guard = run_blocking_io(move || save_job_sync(&data_dir, job_clone, &contents, existing))
            .await?;
        Ok(())
    }

    async fn delete_job(&self, id: &str) -> Result<(), CronPersistenceError> {
        check_job_name(id)?;
        let mut guard = self.cache.lock().await;
        let existing = guard.take();
        let data_dir = self.data_dir.clone();
        let job_id = id.to_owned();
        *guard = run_blocking_io(move || delete_job_sync(&data_dir, &job_id, existing)).await?;
        Ok(())
    }
}

/// Whether `path` is named as a job file: `*.json` but not the suggestions catalogue.
fn is_job_file(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "json")
        && !path
            .file_stem()
            .and_then(OsStr::to_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("suggestions"))
}

fn check_job_name(id: &str) -> Result<(), CronPersistenceError> {
    if id.eq_ignore_ascii_case("suggestions") {
        return Err(CronPersistenceError::Corrupted(
            "reserved catalogue filename".into(),
        ));
    }
    Ok(())
}

/// Return the user's data directory for Hermes.
///
/// On macOS: ~/Library/Application Support/hermes
/// On Linux: ~/.local/share/hermes
/// On Windows: C:\Users\{User}\AppData\Roaming\hermes
fn default_data_dir() -> PathBuf {
    directories::ProjectDirs::from("", "hermes", "hermes")
        .map(|p| p.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cron")
}

// ---------------------------------------------------------------------------
// SqliteJobPersistence
// ---------------------------------------------------------------------------

/// SQLite-based job persistence. Stores all jobs in a single `cron_jobs` table.
///
/// This is more robust than file-based persistence for concurrent access
/// and provides atomic operations.
#[derive(Debug)]
pub struct SqliteJobPersistence {
    db_path: PathBuf,
}

impl SqliteJobPersistence {
    /// Create a new SQLite persistence instance using the default data directory.
    pub fn new() -> Self {
        let dir = default_data_dir();
        Self {
            db_path: dir.join("cron_jobs.db"),
        }
    }

    /// Create a SQLite persistence instance with a custom database path.
    pub fn with_path(db_path: PathBuf) -> Self {
        Self { db_path }
    }

    /// Open a hardened WAL connection and ensure the schema exists.
    fn open_connection(&self) -> Result<rusqlite::Connection, CronPersistenceError> {
        sqlite_hardening::open_hardened_connection(&self.db_path)
    }
}

impl Default for SqliteJobPersistence {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl JobPersistence for SqliteJobPersistence {
    fn coordination_dir(&self) -> Option<PathBuf> {
        let mut dir = self.db_path.clone();
        dir.add_extension("scheduler");
        Some(dir)
    }

    async fn save_jobs(&self, jobs: &[CronJob]) -> Result<(), CronPersistenceError> {
        let mut conn = self.open_connection()?;

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Clear existing and re-insert all
        tx.execute("DELETE FROM cron_jobs", [])?;

        for job in jobs {
            let data = serde_json::to_string(job)?;
            tx.execute(
                "INSERT INTO cron_jobs (id, data) VALUES (?1, ?2)",
                rusqlite::params![job.id, data],
            )?;
        }

        tx.commit()?;

        Ok(())
    }

    async fn load_jobs(&self) -> Result<Vec<CronJob>, CronPersistenceError> {
        let conn = self.open_connection()?;

        let mut stmt = conn.prepare("SELECT data FROM cron_jobs")?;

        let mut rows = stmt.query([])?;
        let mut jobs = Vec::new();
        while let Some(row) = rows.next()? {
            let data: String = row.get(0)?;
            let job = serde_json::from_str::<CronJob>(&data).map_err(|e| {
                CronPersistenceError::Corrupted(format!("failed to parse sqlite cron job row: {e}"))
            })?;
            jobs.push(job);
        }

        Ok(jobs)
    }

    async fn save_job(&self, job: &CronJob) -> Result<(), CronPersistenceError> {
        let conn = self.open_connection()?;
        let data = serde_json::to_string(job)?;

        conn.execute(
            "INSERT OR REPLACE INTO cron_jobs (id, data) VALUES (?1, ?2)",
            rusqlite::params![job.id, data],
        )?;

        Ok(())
    }

    async fn delete_job(&self, id: &str) -> Result<(), CronPersistenceError> {
        let conn = self.open_connection()?;

        conn.execute("DELETE FROM cron_jobs WHERE id = ?1", rusqlite::params![id])?;

        Ok(())
    }
}

#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod tests;
