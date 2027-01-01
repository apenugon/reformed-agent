// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Per-chat mute store behind the gateway's `/mute` toggle.
//!
//! While a chat is muted the gateway drops ordinary messages there before any
//! session or agent work: no turn, no tokens, no reply. Slash commands always
//! get through, so a second `/mute` lifts it. State lives in
//! `<HERMES_HOME>/.chat_mutes.json` (written owner-only: `0o600` on Unix,
//! owner-only DACL on Windows), so a mute survives a restart. Each chat key
//! (`<platform>:<chat_id>`) holds its recent `[start, end]` intervals in Unix
//! seconds, where a null end is indefinite; registered platform names contain
//! no `:`, so splitting on the first `:` keeps keys unambiguous even when
//! `chat_id` includes `:`. The mute check never fails: a missing,
//! unreadable or corrupt store reads as nothing muted, so a broken file can
//! never silence every chat. `/mute` refuses to change a store it cannot read
//! and leaves the file as it is, so the mutes in it can still be recovered.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, SystemTime};

use hermes_core::sync::RwLockExt;
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::Deserializer;
use serde_json::{json, Map, Value};

const STORE_FILE: &str = ".chat_mutes.json";
/// How long a closed interval is kept after it ends.
const CLOSED_RETENTION_SECS: f64 = 600.0;
/// Minimum age before a file's metadata fingerprint is trusted for caching.
///
/// Files modified within this window (or with missing or future timestamps)
/// reload on check so same-tick, same-length external overwrites cannot serve
/// stale mute state on coarse filesystem clocks.
const MTIME_SETTLE_WINDOW: Duration = Duration::from_secs(2);
/// Cap on the initial read buffer pre-allocated from file metadata length.
const MAX_PREALLOC_BYTES: u64 = 1024 * 1024;
/// Maximum distinct store paths retained in the process-wide mute cache.
const MAX_CACHED_STORES: usize = 64;

const UNMUTED: &str = "🔊 Unmuted: I'm listening to this chat again.";
const USAGE: &str = "Usage: `/mute [duration]`, for example `/mute`, `/mute 30m` or `/mute 2h`.";
const MUTED: &str =
    "🔇 Muted. I'll ignore messages in this chat until you send `/mute` again; slash commands still work.";

/// `[start, end]`; `None` ends never.
type Interval = (f64, Option<f64>);
type Store = Map<String, Value>;
type ParsedStore = HashMap<String, Vec<Interval>>;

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

#[derive(Debug)]
struct CachedStore {
    fingerprint: FileFingerprint,
    entries: ParsedStore,
}

#[derive(Debug)]
struct MuteCacheInner {
    stores: HashMap<PathBuf, CachedStore>,
    max_entries: usize,
}

impl MuteCacheInner {
    fn new(max_entries: usize) -> Self {
        Self {
            stores: HashMap::new(),
            max_entries,
        }
    }

    fn insert(&mut self, path: &Path, fingerprint: FileFingerprint, entries: ParsedStore) {
        if !self.stores.contains_key(path) && self.stores.len() >= self.max_entries {
            self.stores.clear();
        }
        self.stores.insert(
            path.to_path_buf(),
            CachedStore {
                fingerprint,
                entries,
            },
        );
    }

    fn invalidate(&mut self, path: &Path, old_fp: Option<FileFingerprint>) {
        self.stores.remove(path);
        if let Some(fp) = old_fp {
            self.stores.retain(|_, entry| entry.fingerprint != fp);
        }
    }
}

struct MuteStoreCache {
    inner: RwLock<MuteCacheInner>,
}

impl MuteStoreCache {
    fn with_capacity(max_entries: usize) -> Self {
        Self {
            inner: RwLock::new(MuteCacheInner::new(max_entries)),
        }
    }

    fn is_muted(&self, path: &Path, key: &str, at: f64) -> bool {
        let observed_at = SystemTime::now();
        let Some(disk_fp) = stat_fingerprint(path) else {
            self.evict_if_present(path);
            return false;
        };
        if !disk_fp.is_cacheable(observed_at) {
            self.evict_if_present(path);
            return read_file_with_fingerprint(path)
                .is_some_and(|(_, text)| is_key_muted_in_json(&text, key, at));
        }
        {
            let guard = self.inner.read_or_recover();
            if let Some(entry) = guard
                .stores
                .get(path)
                .filter(|entry| entry.fingerprint == disk_fp)
            {
                return is_key_muted(&entry.entries, key, at);
            }
        }
        self.reload_and_check(path, key, at, disk_fp)
    }

    fn reload_and_check(
        &self,
        path: &Path,
        key: &str,
        at: f64,
        observed_disk_fp: FileFingerprint,
    ) -> bool {
        let mut guard = self.inner.write_or_recover();
        if let Some(entry) = guard.stores.get(path).filter(|entry| {
            entry.fingerprint == observed_disk_fp
                && observed_disk_fp.is_cacheable(SystemTime::now())
        }) {
            return is_key_muted(&entry.entries, key, at);
        }
        let read_observed_at = SystemTime::now();
        let Some((handle_fp, text)) = read_file_with_fingerprint(path) else {
            guard.stores.remove(path);
            return false;
        };
        let Some(entries) = parse_store_entries(&text) else {
            guard.stores.remove(path);
            return false;
        };
        let muted = is_key_muted(&entries, key, at);
        if let Some(fp) = handle_fp.filter(|fp| fp.is_cacheable(read_observed_at)) {
            guard.insert(path, fp, entries);
        } else {
            guard.stores.remove(path);
        }
        muted
    }

    fn evict_if_present(&self, path: &Path) {
        if !self.inner.read_or_recover().stores.contains_key(path) {
            return;
        }
        self.inner.write_or_recover().stores.remove(path);
    }

    fn invalidate(&self, path: &Path, old_fp: Option<FileFingerprint>) {
        self.inner.write_or_recover().invalidate(path, old_fp);
    }
}

static MUTE_CACHE: LazyLock<MuteStoreCache> =
    LazyLock::new(|| MuteStoreCache::with_capacity(MAX_CACHED_STORES));

fn stat_fingerprint(path: &Path) -> Option<FileFingerprint> {
    fs::metadata(path)
        .ok()
        .map(|meta| FileFingerprint::from_metadata(&meta))
}

fn is_key_muted(entries: &ParsedStore, key: &str, at: f64) -> bool {
    entries
        .get(key)
        .is_some_and(|rows| rows.iter().any(|interval| is_live(interval, at)))
}

fn parse_store_entries(text: &str) -> Option<ParsedStore> {
    let store: Store = serde_json::from_str(text).ok()?;
    let mut entries = HashMap::with_capacity(store.len());
    for (key, value) in store {
        let rows = intervals(Some(&value));
        if !rows.is_empty() {
            entries.insert(key, rows);
        }
    }
    Some(entries)
}

fn read_file_with_fingerprint(path: &Path) -> Option<(Option<FileFingerprint>, String)> {
    let mut file = fs::File::open(path).ok()?;
    let fp = file
        .metadata()
        .ok()
        .map(|meta| FileFingerprint::from_metadata(&meta));
    let cap = fp.map_or(0, |f| f.len.min(MAX_PREALLOC_BYTES) as usize);
    let mut text = String::with_capacity(cap);
    file.read_to_string(&mut text).ok()?;
    Some((fp, text))
}

#[derive(serde::Deserialize)]
struct BorrowedKey<'a>(#[serde(borrow)] Cow<'a, str>);

struct SingleKeyVisitor<'a> {
    target: &'a str,
    at: f64,
}

impl<'de> Visitor<'de> for SingleKeyVisitor<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a mute store JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut muted = false;
        while let Some(BorrowedKey(key)) = map.next_key::<BorrowedKey<'de>>()? {
            if key == self.target {
                let value: Value = map.next_value()?;
                muted = intervals(Some(&value))
                    .iter()
                    .any(|interval| is_live(interval, self.at));
            } else {
                let _: IgnoredAny = map.next_value()?;
            }
        }
        Ok(muted)
    }
}

fn is_key_muted_in_json(text: &str, key: &str, at: f64) -> bool {
    let mut de = serde_json::Deserializer::from_str(text);
    let Ok(muted) = de.deserialize_map(SingleKeyVisitor { target: key, at }) else {
        return false;
    };
    de.end().is_ok() && muted
}

/// The store key for a chat.
pub fn chat_key(platform: &str, chat_id: &str) -> String {
    format!("{platform}:{chat_id}")
}

pub(crate) fn store_path(home: &Path) -> PathBuf {
    let mut buf = OsString::with_capacity(home.as_os_str().len() + STORE_FILE.len() + 1);
    buf.push(home.as_os_str());
    let mut path = PathBuf::from(buf);
    path.push(STORE_FILE);
    path
}

/// The store at `path`, empty when there is none. An error when one exists but
/// cannot be read as a JSON object.
fn read(path: &Path) -> std::io::Result<Store> {
    let store = match std::fs::read_to_string(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        result => result.and_then(|text| Ok(serde_json::from_str(&text)?)),
    };
    store.map_err(|error| std::io::Error::other(format!("cannot read {STORE_FILE}: {error}")))
}

#[cfg(test)]
fn load(home: &Path) -> Store {
    read(&store_path(home)).unwrap_or_default()
}

/// The entry's intervals. A row other than a numeric start and a numeric or
/// null end is skipped, so a malformed row mutes nothing.
fn intervals(entry: Option<&Value>) -> Vec<Interval> {
    entry
        .and_then(|entry| entry.get("intervals"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| match row.as_array().map(Vec::as_slice) {
            Some([start, end]) => {
                let end = if end.is_null() {
                    None
                } else {
                    Some(end.as_f64()?)
                };
                Some((start.as_f64()?, end))
            }
            _ => None,
        })
        .collect()
}

fn end(interval: &Interval) -> f64 {
    interval.1.unwrap_or(f64::INFINITY)
}

fn is_live(interval: &Interval, at: f64) -> bool {
    interval.0 <= at && at < end(interval)
}

/// Ends at `at` every interval still open then, so at most one is ever live,
/// even after the clock steps back. True when one was live at `at`.
fn close_open(rows: &mut [Interval], at: f64) -> bool {
    let mut was_live = false;
    for interval in rows.iter_mut().filter(|interval| end(interval) > at) {
        was_live |= is_live(interval, at);
        interval.1 = Some(at);
    }
    was_live
}

/// True when the chat under `key` was muted at `at`.
pub fn is_muted(home: &Path, key: &str, at: f64) -> bool {
    MUTE_CACHE.is_muted(&store_path(home), key, at)
}

/// Saves `rows` for `key` into `old`, the store read from `path`, dropping every
/// interval that closed more than the retention period before `now` and every
/// chat left without one. The caller holds the store lock.
fn write(path: &Path, old: Store, key: &str, rows: Vec<Interval>, now: f64) -> std::io::Result<()> {
    let mut store = Map::new();
    let others = old
        .into_iter()
        .filter(|(name, _)| name != key)
        .map(|(name, entry)| (name, intervals(Some(&entry))));
    for (name, rows) in others.chain([(key.to_owned(), rows)]) {
        let kept: Vec<Value> = rows
            .iter()
            .filter(|interval| end(interval) > now - CLOSED_RETENTION_SECS)
            .map(|(start, end)| json!([start, end]))
            .collect();
        if !kept.is_empty() {
            store.insert(name, json!({ "intervals": kept }));
        }
    }
    let old_fp = stat_fingerprint(path);
    let bytes = serde_json::to_vec_pretty(&Value::Object(store)).map_err(std::io::Error::other)?;
    let result =
        hermes_config::atomic_write_owner_only(path, &bytes).map_err(std::io::Error::other);
    MUTE_CACHE.invalidate(path, old_fp);
    result
}

/// Mutes `key` from `at`, indefinitely or for `seconds`, ending any mute still
/// open, so a new duration replaces the current end. Returns the new end.
/// The caller holds the lock for the store at `path`.
pub(crate) fn set_mute(
    path: &Path,
    key: &str,
    seconds: Option<f64>,
    at: f64,
) -> std::io::Result<Option<f64>> {
    let until = seconds.map(|seconds| at + seconds);
    let old = read(path)?;
    let mut rows = intervals(old.get(key));
    close_open(&mut rows, at);
    rows.push((at, until));
    write(path, old, key, rows, at)?;
    Ok(until)
}

/// Ends every mute open on `key` at `at`. False when the chat was not muted.
/// The caller holds the lock for the store at `path`.
fn clear_mute(path: &Path, key: &str, at: f64) -> std::io::Result<bool> {
    let old = read(path)?;
    let mut rows = intervals(old.get(key));
    if !close_open(&mut rows, at) {
        return Ok(false);
    }
    write(path, old, key, rows, at)?;
    Ok(true)
}

/// Parses a `/mute` argument into seconds. `Some(None)` is indefinite (empty or
/// `on`); a bare number is minutes; `m`, `h` and `d` and their longer spellings
/// are accepted. `None` for anything else, zero included.
pub fn parse_mute_duration(arg: &str) -> Option<Option<f64>> {
    let arg = arg.trim().to_ascii_lowercase();
    if arg.is_empty() || arg == "on" {
        return Some(None);
    }
    let digits = arg.len() - arg.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let (number, unit) = arg.split_at(digits);
    let unit_seconds: u64 = match unit.trim_start() {
        "" | "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        "d" | "day" | "days" => 86400,
        _ => return None,
    };
    let seconds = number.parse::<u64>().ok()?.checked_mul(unit_seconds)?;
    (seconds > 0).then_some(Some(seconds as f64))
}

/// Time left until `until` in whole minutes, rounded up: `2d 3h`, `1d 0h 59m`,
/// `2h 0m` or `5m` (at least `1m`).
pub fn format_remaining(until: f64, now: f64) -> String {
    let left = ((until - now) / 60.0).ceil().max(1.0) as u64;
    let (days, hours, minutes) = (left / 1440, left % 1440 / 60, left % 60);
    match (days, hours, minutes) {
        (0, 0, _) => format!("{minutes}m"),
        (0, _, _) => format!("{hours}h {minutes}m"),
        (_, _, 0) => format!("{days}d {hours}h"),
        _ => format!("{days}d {hours}h {minutes}m"),
    }
}

fn not_saved(error: impl std::fmt::Display) -> String {
    format!("❌ Could not save the mute: {error}")
}

/// Runs `/mute [duration]` for `key` and returns the reply. A bare `/mute`
/// lifts a live mute; otherwise it mutes, replacing any current end.
///
/// One lock, shared with other processes on the same store, covers the whole
/// change. A linked store is resolved first, so homes that link to one file
/// share its lock. `clock` is read under the lock, so a second `/mute` that
/// waited is never timed before the first.
fn handle_mute(home: &Path, key: &str, args: &str, clock: impl FnOnce() -> f64) -> String {
    let Some(seconds) = parse_mute_duration(args) else {
        return USAGE.to_owned();
    };
    let path = match hermes_config::resolve_credential_link_target(&store_path(home)) {
        Ok(path) => path,
        Err(error) => return not_saved(error),
    };
    let _lock = match hermes_config::loader::lock_for_update(&path) {
        Ok(lock) => lock,
        Err(error) => return not_saved(error),
    };
    let at = clock();
    if args.trim().is_empty() {
        match clear_mute(&path, key, at) {
            Ok(true) => return UNMUTED.to_owned(),
            Ok(false) => {}
            Err(error) => return not_saved(error),
        }
    }
    match set_mute(&path, key, seconds, at) {
        Ok(Some(until)) => format!(
            "🔇 Muted for {}. I'll ignore messages in this chat until then; slash commands still work, and `/mute` again lifts it early.",
            format_remaining(until, at)
        ),
        Ok(None) => MUTED.to_owned(),
        Err(error) => not_saved(error),
    }
}

/// Runs `/mute [duration]` for `key` now and returns the reply. The wait for
/// the store lock sleeps, so it happens on a blocking thread.
pub async fn run_mute(home: PathBuf, key: String, args: String) -> String {
    tokio::task::spawn_blocking(move || handle_mute(&home, &key, &args, now))
        .await
        .unwrap_or_else(not_saved)
}

/// Now in Unix seconds.
pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

#[cfg(test)]
#[path = "chat_mute_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "chat_mute_cache_tests.rs"]
mod cache_tests;
