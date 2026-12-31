// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Revision stamp and incremental metadata cache for [`super::FileJobPersistence`].
//!
//! Each mutation atomically updates `.scheduler/state.rev` with a fresh 128-bit
//! revision token. Reads verify the stamp before enumerating `data_dir` and
//! compare per-file fingerprints so unchanged non-racy job files skip file
//! opens and JSON deserialization while external additions, deletions, and
//! in-place edits remain immediately visible.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{is_job_file, secure_dir_sync, secure_file_sync, CronPersistenceError};
use crate::job::CronJob;

pub(super) const SCHEDULER_DIR: &str = ".scheduler";
pub(super) const STAMP_FILE: &str = "state.rev";
pub(super) const STAMP_MAGIC: [u8; 4] = *b"HCR\x01";
pub(super) const STAMP_LEN: usize = 20;

const HIGH_RES_RACY_WINDOW: Duration = Duration::from_millis(50);
const COARSE_RACY_WINDOW: Duration = Duration::from_secs(2);

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_CACHE_EPOCH: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_store_id() -> u64 {
    NEXT_STORE_ID.fetch_add(1, Ordering::Relaxed)
}

pub(super) fn next_cache_epoch() -> u64 {
    NEXT_CACHE_EPOCH.fetch_add(1, Ordering::Relaxed)
}

/// Zero-cost parse counter in production; tracks disk JSON parses under `cfg(test)`.
#[derive(Debug, Clone)]
pub(super) struct ParseMeter {
    #[cfg(test)]
    counter: Arc<AtomicU64>,
}

impl ParseMeter {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(test)]
            counter: Arc::new(AtomicU64::new(0)),
        }
    }

    fn record_parse(&self) {
        #[cfg(test)]
        self.counter.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn count(&self) -> u64 {
        self.counter.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn reset(&self) {
        self.counter.store(0, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StampRead {
    Valid([u8; 16]),
    Missing,
    Corrupt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl FileFingerprint {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (ino, ctime, ctime_nsec) = {
            use std::os::unix::fs::MetadataExt;
            (meta.ino(), meta.ctime(), meta.ctime_nsec())
        };
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            created: meta.created().ok(),
            #[cfg(unix)]
            ino,
            #[cfg(unix)]
            ctime,
            #[cfg(unix)]
            ctime_nsec,
        }
    }
}

#[derive(Debug)]
struct CachedJobEntry {
    fingerprint: FileFingerprint,
    racy: bool,
    seen_gen: u64,
    job: CronJob,
}

#[derive(Debug)]
pub(super) struct JobCache {
    stamp: Option<[u8; 16]>,
    epoch: u64,
    scan_gen: u64,
    entries: HashMap<OsString, CachedJobEntry>,
}

impl JobCache {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(super) fn clone_jobs(&self) -> Vec<CronJob> {
        self.entries
            .values()
            .map(|entry| entry.job.clone())
            .collect()
    }

    fn stamp_matches(&self, disk: StampRead) -> bool {
        match disk {
            StampRead::Valid(token) => self.stamp == Some(token),
            StampRead::Missing => self.stamp.is_none(),
            StampRead::Corrupt => false,
        }
    }
}

pub(super) enum RefreshSync {
    Cached(JobCache),
    Uncached(Vec<CronJob>),
}

pub(super) async fn run_blocking_io<T, F>(op: F) -> Result<T, CronPersistenceError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CronPersistenceError> + Send + 'static,
{
    tokio::task::spawn_blocking(op)
        .await
        .map_err(|err| CronPersistenceError::Io(io::Error::other(err)))?
}

pub(super) fn is_racy_mtime(modified: Option<SystemTime>, observed_at: SystemTime) -> bool {
    let Some(modified) = modified else {
        return true;
    };
    let window = match modified.duration_since(UNIX_EPOCH) {
        Ok(since_epoch) if since_epoch.subsec_nanos() == 0 => COARSE_RACY_WINDOW,
        _ => HIGH_RES_RACY_WINDOW,
    };
    match observed_at.duration_since(modified) {
        Ok(age) => age < window,
        Err(_) => true,
    }
}

pub(super) fn read_stamp_sync(data_dir: &Path) -> StampRead {
    let path = data_dir.join(SCHEDULER_DIR).join(STAMP_FILE);
    match std::fs::read(&path) {
        Ok(bytes) if bytes.len() == STAMP_LEN && bytes[..4] == STAMP_MAGIC => {
            let mut token = [0u8; 16];
            token.copy_from_slice(&bytes[4..]);
            StampRead::Valid(token)
        }
        Ok(_) => StampRead::Corrupt,
        Err(err) if err.kind() == io::ErrorKind::NotFound => StampRead::Missing,
        Err(_) => StampRead::Corrupt,
    }
}

fn try_write_stamp_sync(data_dir: &Path) -> io::Result<[u8; 16]> {
    let sched_dir = data_dir.join(SCHEDULER_DIR);
    std::fs::create_dir_all(&sched_dir)?;
    secure_dir_sync(&sched_dir)?;
    let token = *uuid::Uuid::new_v4().as_bytes();
    let mut payload = [0u8; STAMP_LEN];
    payload[..4].copy_from_slice(&STAMP_MAGIC);
    payload[4..].copy_from_slice(&token);
    let tmp = sched_dir.join(format!(".{STAMP_FILE}.{}.tmp", uuid::Uuid::new_v4()));
    let dst = sched_dir.join(STAMP_FILE);
    let write_result = (|| -> io::Result<()> {
        std::fs::write(&tmp, payload)?;
        secure_file_sync(&tmp)?;
        std::fs::rename(&tmp, &dst)?;
        secure_file_sync(&dst)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result.map(|()| token)
}

fn write_stamp_sync(data_dir: &Path) -> Option<[u8; 16]> {
    match try_write_stamp_sync(data_dir) {
        Ok(token) => Some(token),
        Err(err) => {
            tracing::warn!(error = %err, "failed to update cron job cache stamp");
            None
        }
    }
}

fn ensure_dir_sync(data_dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    secure_dir_sync(data_dir)
}

fn open_data_dir_sync(
    data_dir: &Path,
    harden_existing: bool,
) -> Result<std::fs::ReadDir, CronPersistenceError> {
    match std::fs::read_dir(data_dir) {
        Ok(entries) => {
            if harden_existing {
                secure_dir_sync(data_dir)?;
            }
            Ok(entries)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            ensure_dir_sync(data_dir)?;
            Ok(std::fs::read_dir(data_dir)?)
        }
        Err(err) => Err(CronPersistenceError::Io(err)),
    }
}

fn atomic_write_job_sync(data_dir: &Path, id: &str, contents: &str) -> io::Result<()> {
    let dst = hermes_config::resolve_symlink_target(&data_dir.join(format!("{id}.json")));
    // A dangling link can name a folder that does not exist yet.
    let parent = dst.parent().unwrap_or(data_dir);
    std::fs::create_dir_all(parent)?;
    let tmp = dst.with_file_name(format!(".{}.{}.tmp", id, uuid::Uuid::new_v4()));
    let write_result = (|| -> io::Result<()> {
        std::fs::write(&tmp, contents)?;
        secure_file_sync(&tmp)?;
        std::fs::rename(&tmp, &dst)?;
        secure_file_sync(&dst)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

fn parse_job_file_sync(path: &Path, meter: &ParseMeter) -> Result<CronJob, CronPersistenceError> {
    meter.record_parse();
    let contents = std::fs::read_to_string(path)?;
    serde_json::from_str::<CronJob>(&contents).map_err(|e| {
        CronPersistenceError::Corrupted(format!(
            "failed to parse job file {}: {}",
            path.display(),
            e
        ))
    })
}

fn full_load_sync(
    entries: std::fs::ReadDir,
    stamp: StampRead,
    meter: &ParseMeter,
) -> Result<RefreshSync, CronPersistenceError> {
    let scan_time = SystemTime::now();
    let valid_stamp = match stamp {
        StampRead::Valid(token) => Some(Some(token)),
        StampRead::Missing => Some(None),
        StampRead::Corrupt => None,
    };
    let mut uncached = Vec::new();
    let mut cached = HashMap::new();
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        if !is_job_file(Path::new(&file_name)) {
            continue;
        }
        let meta = entry.metadata()?;
        let job = parse_job_file_sync(&entry.path(), meter)?;
        if valid_stamp.is_some() {
            let fingerprint = FileFingerprint::from_metadata(&meta);
            let racy =
                meta.file_type().is_symlink() || is_racy_mtime(fingerprint.modified, scan_time);
            cached.insert(
                file_name,
                CachedJobEntry {
                    fingerprint,
                    racy,
                    seen_gen: 1,
                    job,
                },
            );
        } else {
            uncached.push(job);
        }
    }
    match valid_stamp {
        Some(stamp) => Ok(RefreshSync::Cached(JobCache {
            stamp,
            epoch: next_cache_epoch(),
            scan_gen: 1,
            entries: cached,
        })),
        None => Ok(RefreshSync::Uncached(uncached)),
    }
}

struct ScanProgress {
    scan_time: SystemTime,
    scan_gen: u64,
    seen_existing: usize,
    verified_files: usize,
    jobs_changed: bool,
    added: Vec<(OsString, CachedJobEntry)>,
}

fn refresh_entry_sync(
    entry: &std::fs::DirEntry,
    file_name: OsString,
    cache: &mut JobCache,
    progress: &mut ScanProgress,
    meter: &ParseMeter,
) -> Result<(), CronPersistenceError> {
    let meta = entry.metadata()?;
    let file_type = meta.file_type();
    let fp = FileFingerprint::from_metadata(&meta);
    let racy_now = file_type.is_symlink() || is_racy_mtime(fp.modified, progress.scan_time);
    if let Some(existing) = cache.entries.get_mut(&file_name) {
        existing.seen_gen = progress.scan_gen;
        progress.seen_existing += 1;
        if !file_type.is_dir() && !racy_now && !existing.racy && existing.fingerprint == fp {
            return Ok(());
        }
        progress.verified_files += 1;
        let job = parse_job_file_sync(&entry.path(), meter)?;
        if existing.job != job {
            existing.job = job;
            progress.jobs_changed = true;
        }
        existing.fingerprint = fp;
        existing.racy = racy_now;
        return Ok(());
    }
    progress.verified_files += 1;
    let job = parse_job_file_sync(&entry.path(), meter)?;
    progress.jobs_changed = true;
    progress.added.push((
        file_name,
        CachedJobEntry {
            fingerprint: fp,
            racy: racy_now,
            seen_gen: progress.scan_gen,
            job,
        },
    ));
    Ok(())
}

fn incremental_refresh_sync(
    data_dir: &Path,
    entries: std::fs::ReadDir,
    mut cache: JobCache,
    disk_stamp: Option<[u8; 16]>,
    meter: &ParseMeter,
) -> Result<RefreshSync, CronPersistenceError> {
    let stamp_changed = cache.stamp != disk_stamp;
    cache.scan_gen = cache.scan_gen.wrapping_add(1);
    let mut progress = ScanProgress {
        scan_time: SystemTime::now(),
        scan_gen: cache.scan_gen,
        seen_existing: 0,
        verified_files: 0,
        jobs_changed: false,
        added: Vec::new(),
    };
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        if is_job_file(Path::new(&file_name)) {
            refresh_entry_sync(&entry, file_name, &mut cache, &mut progress, meter)?;
        }
    }
    if progress.seen_existing < cache.entries.len() {
        cache
            .entries
            .retain(|_, entry| entry.seen_gen == progress.scan_gen);
        progress.jobs_changed = true;
    }
    cache.entries.extend(progress.added);
    if let Some(token) = disk_stamp.filter(|_| {
        stamp_changed
            && !progress.jobs_changed
            && progress.verified_files == 0
            && !cache.entries.is_empty()
    }) {
        let fresh = std::fs::read_dir(data_dir)?;
        return full_load_sync(fresh, StampRead::Valid(token), meter);
    }
    cache.stamp = disk_stamp;
    if progress.jobs_changed {
        cache.epoch = next_cache_epoch();
    }
    Ok(RefreshSync::Cached(cache))
}

pub(super) fn refresh_cache_sync(
    data_dir: &Path,
    existing: Option<JobCache>,
    meter: &ParseMeter,
) -> Result<RefreshSync, CronPersistenceError> {
    // Read the stamp before enumerating files so any concurrent write whose new
    // stamp is observed is guaranteed to have already persisted its job file.
    let disk_stamp = read_stamp_sync(data_dir);
    let entries = open_data_dir_sync(data_dir, existing.is_none())?;
    match (existing, disk_stamp) {
        (Some(cache), StampRead::Valid(token)) => {
            incremental_refresh_sync(data_dir, entries, cache, Some(token), meter)
        }
        (Some(cache), StampRead::Missing) if cache.stamp.is_none() => {
            incremental_refresh_sync(data_dir, entries, cache, None, meter)
        }
        (_, stamp) => full_load_sync(entries, stamp, meter),
    }
}

pub(super) fn save_job_sync(
    data_dir: &Path,
    job: CronJob,
    contents: &str,
    existing: Option<JobCache>,
) -> Result<Option<JobCache>, CronPersistenceError> {
    ensure_dir_sync(data_dir)?;
    let prev_matches = existing
        .as_ref()
        .is_some_and(|cache| cache.stamp_matches(read_stamp_sync(data_dir)));
    atomic_write_job_sync(data_dir, &job.id, contents)?;
    let Some(stamp) = write_stamp_sync(data_dir) else {
        return Ok(None);
    };
    let Some(mut cache) = existing.filter(|_| prev_matches) else {
        return Ok(None);
    };
    let file_name = OsString::from(format!("{}.json", job.id));
    let Some(meta) = regular_file_metadata(&data_dir.join(&file_name)) else {
        return Ok(None);
    };
    cache.stamp = Some(stamp);
    cache.epoch = next_cache_epoch();
    cache.entries.insert(
        file_name,
        CachedJobEntry {
            fingerprint: FileFingerprint::from_metadata(&meta),
            racy: true,
            seen_gen: cache.scan_gen,
            job,
        },
    );
    Ok(Some(cache))
}

pub(super) fn regular_file_metadata(path: &Path) -> Option<std::fs::Metadata> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|meta| !meta.file_type().is_symlink())
}

pub(super) fn save_jobs_sync(
    data_dir: &Path,
    jobs: &[(String, String)],
) -> Result<(), CronPersistenceError> {
    ensure_dir_sync(data_dir)?;
    let mut keep_ids = HashSet::with_capacity(jobs.len());
    for (id, contents) in jobs {
        atomic_write_job_sync(data_dir, id, contents)?;
        keep_ids.insert(id.as_str());
    }
    for entry in std::fs::read_dir(data_dir)? {
        let path = entry?.path();
        if is_job_file(&path)
            && path
                .file_stem()
                .and_then(OsStr::to_str)
                .is_some_and(|stem| !keep_ids.contains(stem))
        {
            std::fs::remove_file(path)?;
        }
    }
    let _ = write_stamp_sync(data_dir);
    Ok(())
}

pub(super) fn delete_job_sync(
    data_dir: &Path,
    id: &str,
    existing: Option<JobCache>,
) -> Result<Option<JobCache>, CronPersistenceError> {
    let file_name = OsString::from(format!("{id}.json"));
    let path = data_dir.join(&file_name);
    let prev_matches = existing
        .as_ref()
        .is_some_and(|cache| cache.stamp_matches(read_stamp_sync(data_dir)));
    match std::fs::remove_file(&path) {
        Ok(()) => {
            let Some(stamp) = write_stamp_sync(data_dir) else {
                return Ok(None);
            };
            let Some(mut cache) = existing.filter(|_| prev_matches) else {
                return Ok(None);
            };
            if cache.entries.remove(&file_name).is_none() {
                return Ok(None);
            }
            cache.stamp = Some(stamp);
            cache.epoch = next_cache_epoch();
            Ok(Some(cache))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(existing),
        Err(err) => Err(CronPersistenceError::Io(err)),
    }
}
