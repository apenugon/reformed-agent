// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Cross-process persistent revocation list for dashboard basic-auth sessions.
//!
//! Stores `{ "<sid>": <expiry_unix_seconds> }` atomically under
//! `<hermes_home>/dashboard_auth/basic-revoked-sessions.json` with owner-only
//! permissions (`0o600` on Unix and owner-only DACL on Windows).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::Duration;
use std::time::SystemTime;

use hermes_config::loader::atomic_write_owner_only;
use hermes_config::owner_only::create_dir_owner_only;
use hermes_core::sync::RwLockExt;
use serde_json::Value;

pub(super) const REVOKED_RELATIVE_PATH: &str = "dashboard_auth/basic-revoked-sessions.json";

/// Minimum age before a file's metadata fingerprint is trusted for caching.
///
/// Files modified within this window (or with missing or future timestamps)
/// reload on check so same-tick, same-length external overwrites cannot serve
/// stale revocation state on coarse filesystem clocks.
const MTIME_SETTLE_WINDOW: Duration = Duration::from_secs(2);

/// Cap on the initial read buffer pre-allocated from file metadata length.
const MAX_PREALLOC_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: (i64, i64),
    #[cfg(windows)]
    created: Option<SystemTime>,
}

impl FileFingerprint {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            ctime: (meta.ctime(), meta.ctime_nsec()),
            #[cfg(windows)]
            created: meta.created().ok(),
        }
    }

    fn is_cacheable(self, observed_at: SystemTime) -> bool {
        let Some(modified) = self.modified else {
            return false;
        };
        observed_at
            .duration_since(modified)
            .is_ok_and(|age| age >= MTIME_SETTLE_WINDOW)
    }
}

#[derive(Debug, Default)]
struct RevocationCache {
    entries: BTreeMap<String, i64>,
    fingerprint: Option<FileFingerprint>,
}

#[derive(Debug)]
pub(super) struct RevocationStore {
    path: PathBuf,
    cache: RwLock<RevocationCache>,
}

impl RevocationStore {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: RwLock::new(RevocationCache::default()),
        }
    }

    /// Returns `true` when `sid` is empty (fail-closed) or currently revoked.
    pub(super) fn is_revoked(&self, sid: &str, now_unix: i64) -> bool {
        if sid.is_empty() {
            return true;
        }
        let now = SystemTime::now();
        let disk_fp = fs::metadata(&self.path)
            .ok()
            .map(|meta| FileFingerprint::from_metadata(&meta));
        {
            let guard = self.cache.read_or_recover();
            if is_fresh_hit(guard.fingerprint, disk_fp, now) {
                return is_sid_revoked(&guard.entries, sid, now_unix);
            }
        }
        self.reload_and_check(sid, now_unix, disk_fp)
    }

    /// Records `sid` as revoked until at least `expires_at` and persists atomically
    /// under a cross-process advisory file lock.
    pub(super) fn revoke(&self, sid: &str, expires_at: i64, now_unix: i64) {
        if sid.is_empty() {
            return;
        }
        let mut guard = self.cache.write_or_recover();
        let _file_lock = match lock_revocation_file(&self.path) {
            Ok(lock) => Some(lock),
            Err(err) => {
                tracing::warn!(error = %err, "dashboard-auth-basic: failed to lock revocation store");
                None
            }
        };
        reload_from_disk(&self.path, &mut guard);
        guard.entries.retain(|_, exp| *exp > now_unix);
        guard
            .entries
            .entry(sid.to_string())
            .and_modify(|existing| *existing = (*existing).max(expires_at))
            .or_insert(expires_at);
        guard.fingerprint = None;
        if let Err(err) = write_revoked_atomically(&self.path, &guard.entries) {
            tracing::warn!(error = %err, "dashboard-auth-basic: failed to persist revoked session");
        }
    }

    fn reload_and_check(
        &self,
        sid: &str,
        now_unix: i64,
        observed_disk_fp: Option<FileFingerprint>,
    ) -> bool {
        let mut guard = self.cache.write_or_recover();
        if !is_fresh_hit(guard.fingerprint, observed_disk_fp, SystemTime::now()) {
            reload_from_disk(&self.path, &mut guard);
        }
        is_sid_revoked(&guard.entries, sid, now_unix)
    }
}

fn is_fresh_hit(
    cached: Option<FileFingerprint>,
    disk: Option<FileFingerprint>,
    now: SystemTime,
) -> bool {
    match (cached, disk) {
        (None, None) => true,
        (Some(cached_fp), Some(disk_fp)) => cached_fp == disk_fp && disk_fp.is_cacheable(now),
        _ => false,
    }
}

fn is_sid_revoked(entries: &BTreeMap<String, i64>, sid: &str, now_unix: i64) -> bool {
    entries.get(sid).copied().unwrap_or(0) > now_unix
}

fn revocation_parent(path: &Path) -> io::Result<&Path> {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "revocation path has no parent directory",
            )
        })
}

fn lock_revocation_file(path: &Path) -> io::Result<fs::File> {
    let parent = revocation_parent(path)?;
    create_dir_owner_only(parent)?;
    let mut lock_name = path.file_name().unwrap_or_default().to_os_string();
    lock_name.push(".lock");
    let lock_path = parent.join(lock_name);
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

fn reload_from_disk(path: &Path, cache: &mut RevocationCache) {
    let observed_at = SystemTime::now();
    let Ok(mut file) = fs::File::open(path) else {
        cache.fingerprint = None;
        return;
    };
    let fp = file
        .metadata()
        .ok()
        .map(|meta| FileFingerprint::from_metadata(&meta));
    let cap = fp.map_or(0, |f| f.len.min(MAX_PREALLOC_BYTES) as usize);
    let mut raw = String::with_capacity(cap);
    if file.read_to_string(&mut raw).is_err() {
        cache.fingerprint = None;
        return;
    }
    if merge_json_entries(&raw, &mut cache.entries) {
        cache.fingerprint = fp.filter(|f| f.is_cacheable(observed_at));
    } else {
        cache.fingerprint = None;
    }
}

fn merge_json_entries(raw: &str, entries: &mut BTreeMap<String, i64>) -> bool {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    for (sid, value) in map {
        if let Some(exp) = value.as_i64() {
            entries
                .entry(sid)
                .and_modify(|existing| *existing = (*existing).max(exp))
                .or_insert(exp);
        }
    }
    true
}

fn write_revoked_atomically(
    path: &Path,
    entries: &BTreeMap<String, i64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let parent = revocation_parent(path)?;
    create_dir_owner_only(parent)?;
    let bytes = serde_json::to_vec(entries).expect("revocation map is serializable");
    atomic_write_owner_only(path, &bytes)?;
    Ok(())
}

#[cfg(test)]
#[path = "revocation_tests.rs"]
mod tests;
