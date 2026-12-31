// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! The secret values this process holds, matched exactly.
//!
//! Pattern redaction finds text shaped like a credential, so a secret with no
//! known shape passes it. This module knows the values themselves: those of
//! environment variables with credential names, where the active profile's
//! `.env`, a vault hydration or the shell put them, and those registered when
//! the configuration loads or a credential file (the token store, credential
//! pool, `auth.json`, OAuth files and the Honcho plug-in's `honcho.json`) is
//! read or written. Redaction masks them, and the tool registry refuses a
//! call whose arguments carry one.
//!
//! shortcut: only the exact text is matched. A copy that was encoded (base64,
//! percent-encoding of reserved characters) or split across arguments is not
//! found; catching those needs a decoder per encoding. Amongst the credential
//! files read without registering what they hold are the Lumio token
//! (`hermes-cli` `lumio.rs`, `load_token`), a Weixin account token
//! (`main/auth_providers.rs`, `load_persisted_weixin_token`), the Skills Hub
//! token (`command_cli_chat_skills/publish.rs`) and a Vertex service account
//! file with its private key (`hermes-agent` `vertex/credentials.rs`).
//!
//! Other credential-name rules serve other purposes: the import filter in
//! `hermes-cli` (`agent_import.rs`), the gateway's agent cache key and the
//! redactor's key sets in `hermes-intelligence`.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::sync::RwLockExt;

/// Shorter values are never treated as secrets: masking or refusing a short
/// common string would break ordinary text more often than it caught a leak.
const MIN_SECRET_CHARS: usize = 8;

/// A shorter start of a key may be its public prefix, such as `sk-proj-`, or an ordinary word.
const MIN_KEY_START_LEN: usize = 16;

/// A value of only letters must be at least this long: a word such as
/// `required` or `disabled` under a credential-named key is a setting.
const MIN_LETTERS_ONLY_CHARS: usize = 16;

/// Default NFA/DFA compilation limit for the multi-pattern literal matcher.
const DEFAULT_MATCHER_SIZE_LIMIT: usize = 10 * 1024 * 1024;

/// Keys that local OpenAI-compatible servers document as throwaway values,
/// compared without case. They appear in ordinary paths and commands.
const PLACEHOLDER_VALUES: &[&str] = &[
    "not-needed",
    "lm-studio",
    "no-key-required",
    "sk-no-key-required",
    "dummy-key",
];

const NON_SECRET_LAST_WORDS: &[&[u8]] = &[
    b"PATH",
    b"FILE",
    b"DIR",
    b"ENV",
    b"URL",
    b"ID",
    b"ENDPOINT",
    b"TYPE",
    b"SECONDS",
    b"STDOUT",
    b"AT",
    b"IN",
];

const SECRET_LAST_WORDS: &[&[u8]] = &[b"PASS", b"AUTH", b"AUTHORIZATION", b"COOKIE"];

const SECRET_ANY_WORDS: &[&[u8]] = &[
    b"PASSWD",
    b"PASSPHRASE",
    b"CREDENTIAL",
    b"CREDENTIALS",
    b"PAT",
];

const SECRET_WORD_SUFFIXES: &[&[u8]] = &[b"KEY", b"TOKEN", b"SECRET", b"PASSWORD"];

/// What masked text shows in place of a secret value.
pub const MASK: &str = "***";

/// Masks a secret for operator display: `"(empty)"` when empty, `short_mask`
/// when shorter than `min_chars` characters, or `<first4>***<last4>` /
/// `***<last4>` depending on `show_prefix`.
pub fn mask_secret_preview(
    secret: &str,
    show_prefix: bool,
    min_chars: usize,
    short_mask: &str,
) -> String {
    if secret.is_empty() {
        return "(empty)".to_string();
    }
    if secret.chars().count() < min_chars {
        return short_mask.to_string();
    }
    let tail = &secret[secret.ceil_char_boundary(secret.len().saturating_sub(4))..];
    if show_prefix {
        let head = &secret[..secret.floor_char_boundary(4)];
        format!("{head}***{tail}")
    } else {
        format!("***{tail}")
    }
}

/// Masks a secret showing up to 4 leading and trailing characters only when
/// at least 20 characters long, hiding shorter values and their lengths.
pub fn mask_secret(secret: &str) -> String {
    mask_secret_preview(secret, true, 20, "********")
}

struct RegisteredStore {
    entries: Vec<(String, String)>,
    version: u64,
}

/// Values registered from loaded configuration, with the label each is
/// reported under.
static REGISTERED: LazyLock<RwLock<RegisteredStore>> = LazyLock::new(|| {
    RwLock::new(RegisteredStore {
        entries: Vec::new(),
        version: 0,
    })
});

static REGISTERED_VERSION: AtomicU64 = AtomicU64::new(0);

enum SecretMatcher {
    Empty,
    Regex(Regex),
    Fallback,
}

struct CompiledSecrets {
    entries: Vec<(String, String)>,
    matcher: SecretMatcher,
    max_len: usize,
    any_contains_star: bool,
}

struct SnapshotCache {
    initialized: bool,
    registered_version: u64,
    #[cfg(windows)]
    raw_env: Vec<u16>,
    env_secrets: Vec<(String, String)>,
    compiled: Arc<CompiledSecrets>,
}

static CACHE: LazyLock<RwLock<SnapshotCache>> = LazyLock::new(|| {
    RwLock::new(SnapshotCache {
        initialized: false,
        registered_version: 0,
        #[cfg(windows)]
        raw_env: Vec::new(),
        env_secrets: Vec::new(),
        compiled: Arc::new(CompiledSecrets::empty()),
    })
});

trait AsciiUnit: Copy {
    fn to_ascii_alnum(self) -> Option<u8>;
}

impl AsciiUnit for u8 {
    #[inline]
    fn to_ascii_alnum(self) -> Option<u8> {
        self.is_ascii_alphanumeric().then_some(self)
    }
}

#[cfg(any(windows, test))]
impl AsciiUnit for u16 {
    #[inline]
    fn to_ascii_alnum(self) -> Option<u8> {
        u8::try_from(self).ok().filter(u8::is_ascii_alphanumeric)
    }
}

fn word_eq_ascii<T: AsciiUnit>(word: &[T], upper: &[u8]) -> bool {
    word.len() == upper.len()
        && word.iter().zip(upper.iter()).all(|(&unit, &expected)| {
            unit.to_ascii_alnum()
                .is_some_and(|byte| byte.to_ascii_uppercase() == expected)
        })
}

fn word_ends_with_ascii<T: AsciiUnit>(word: &[T], upper_suffix: &[u8]) -> bool {
    word.len() >= upper_suffix.len()
        && word_eq_ascii(&word[word.len() - upper_suffix.len()..], upper_suffix)
}

fn is_identifier_name<T: AsciiUnit>(word_count: usize, first_four: [&[T]; 4]) -> bool {
    let hermes_session = word_count == 3
        && word_eq_ascii(first_four[0], b"HERMES")
        && word_eq_ascii(first_four[1], b"SESSION")
        && word_eq_ascii(first_four[2], b"KEY");
    let git_config_index = word_count == 4
        && word_eq_ascii(first_four[0], b"GIT")
        && word_eq_ascii(first_four[1], b"CONFIG")
        && word_eq_ascii(first_four[2], b"KEY")
        && first_four[3]
            .iter()
            .all(|unit| unit.to_ascii_alnum().is_some_and(|b| b.is_ascii_digit()));
    hermes_session || git_config_index
}

fn is_secret_word<T: AsciiUnit>(word: &[T]) -> bool {
    SECRET_ANY_WORDS.iter().any(|w| word_eq_ascii(word, w))
        || SECRET_WORD_SUFFIXES
            .iter()
            .any(|s| word_ends_with_ascii(word, s))
}

fn is_secret_name_units<T: AsciiUnit>(input: &[T]) -> bool {
    let mut word_count = 0usize;
    let mut first_four: [&[T]; 4] = [&[]; 4];
    let mut last: &[T] = &[];
    let mut any_secret_word = false;

    let mut i = 0;
    while i < input.len() {
        while i < input.len() && input[i].to_ascii_alnum().is_none() {
            i += 1;
        }
        let start = i;
        while i < input.len() && input[i].to_ascii_alnum().is_some() {
            i += 1;
        }
        if start == i {
            break;
        }
        let word = &input[start..i];
        if word_count < first_four.len() {
            first_four[word_count] = word;
        }
        word_count += 1;
        last = word;
        if !any_secret_word && is_secret_word(word) {
            any_secret_word = true;
        }
    }

    if word_count == 0
        || is_identifier_name(word_count, first_four)
        || NON_SECRET_LAST_WORDS.iter().any(|w| word_eq_ascii(last, w))
    {
        return false;
    }

    any_secret_word
        || SECRET_LAST_WORDS.iter().any(|w| word_eq_ascii(last, w))
        || (word_count > 1 && word_eq_ascii(last, b"PWD"))
}

/// Whether a variable or field name names a credential. Words are split on
/// anything but ASCII letters and digits; case is ignored. A name counts when
/// a word ends with `KEY`, `TOKEN`, `SECRET` or `PASSWORD` (`APIKEY`,
/// `PGPASSWORD`), or is `PASSWD`, `PASSPHRASE`, `CREDENTIAL`, `CREDENTIALS` or
/// `PAT` (a personal access token), or the last word is `PASS`, `AUTH`,
/// `AUTHORIZATION`, `COOKIE` or, after another word, `PWD`. It does not count
/// when the last word is `PATH`, `FILE`, `DIR`, `ENV`, `URL`, `ID`,
/// `ENDPOINT`, `TYPE`, `SECONDS`, `STDOUT`, `AT` or `IN`, which name where a
/// secret is kept, which one it is, a setting about it or when it expires
/// (`agent_key_expires_at`), or for
/// names that hold identifiers: Git's indexed `GIT_CONFIG_KEY_<n>` option
/// names and `HERMES_SESSION_KEY`, the gateway session.
pub fn is_secret_name(name: &str) -> bool {
    is_secret_name_units(name.as_bytes())
}

/// Whether a value under a credential name is worth matching: long enough,
/// not only a short word, not a documented placeholder, not a `${VAR}`
/// reference and, unless it comes from a credential file, which holds no
/// paths (standard base64 may start with `/`), not a path.
fn is_secret_value(value: &str, credential_file: bool) -> bool {
    let chars = value.chars().count();
    let letters_only = value.chars().all(|c| c.is_ascii_alphabetic());
    let bytes = value.as_bytes();
    let is_path = value.starts_with(['/', '~'])
        || value.starts_with("./")
        || value.starts_with("../")
        || (bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'));
    chars >= MIN_SECRET_CHARS
        && (!letters_only || chars >= MIN_LETTERS_ONLY_CHARS)
        && (credential_file || !is_path)
        && !value.starts_with("${")
        && !PLACEHOLDER_VALUES
            .iter()
            .any(|placeholder| value.eq_ignore_ascii_case(placeholder))
}

/// Adds `value` to `known` as reported by `label`. A `Bearer` or `Basic`
/// value under an authorisation name (last word `AUTHORIZATION` or `AUTH`)
/// counts only through its credential, which is added without the scheme too,
/// since a model would send the token alone. Values too short or plain to be
/// secrets, and values already known, are skipped.
fn add_value(known: &mut Vec<(String, String)>, label: &str, value: &str, credential_file: bool) {
    let value = value.trim();
    let authorisation = label
        .rsplit(|c: char| !c.is_ascii_alphanumeric())
        .find(|word| !word.is_empty())
        .is_some_and(|last| {
            last.eq_ignore_ascii_case("AUTHORIZATION") || last.eq_ignore_ascii_case("AUTH")
        });
    let bare = ["Bearer ", "Basic "]
        .iter()
        .filter(|_| authorisation)
        .find_map(|scheme| {
            value
                .get(..scheme.len())
                .filter(|head| head.eq_ignore_ascii_case(scheme))
                .map(|_| value[scheme.len()..].trim())
        });
    if bare.is_some_and(|credential| !is_secret_value(credential, credential_file)) {
        return;
    }
    for form in std::iter::once(value).chain(bare) {
        if is_secret_value(form, credential_file) && !known.iter().any(|(_, seen)| seen == form) {
            known.push((label.to_string(), form.to_string()));
        }
    }
}

/// Records `value` as a secret reported as `label`, unless it is too short or
/// plain to be one.
pub fn register(label: &str, value: &str) {
    register_value(label, value, false);
}

/// As [`register`], for a value from a credential file: one that starts like
/// a path counts too.
pub fn register_credential(label: &str, value: &str) {
    register_value(label, value, true);
}

fn register_value(label: &str, value: &str, credential_file: bool) {
    let mut registered = REGISTERED.write_or_recover();
    let before = registered.entries.len();
    add_value(&mut registered.entries, label, value, credential_file);
    if registered.entries.len() != before {
        registered.version += 1;
        REGISTERED_VERSION.store(registered.version, Ordering::Release);
    }
}

/// Registers every string or number held under a credential-named key
/// anywhere in `value`, each labelled with its dotted path from `prefix`.
pub fn register_json(prefix: &str, value: &Value) {
    register_json_values(prefix, value, false);
}

/// As [`register_json`], for a credential file's JSON: values that start like
/// a path count too.
pub fn register_credential_json(prefix: &str, value: &Value) {
    register_json_values(prefix, value, true);
}

fn register_json_values(prefix: &str, value: &Value, credential_file: bool) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let label = format!("{prefix}.{key}");
                match item {
                    Value::String(text) if is_secret_name(key) => {
                        register_value(&label, text, credential_file)
                    }
                    Value::Number(number) if is_secret_name(key) => {
                        register_value(&label, &number.to_string(), credential_file)
                    }
                    _ => register_json_values(&label, item, credential_file),
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                register_json_values(&format!("{prefix}[{index}]"), item, credential_file);
            }
        }
        _ => {}
    }
}

#[cfg(windows)]
#[deny(unsafe_op_in_unsafe_fn)]
mod win_env {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetEnvironmentStringsW() -> *mut u16;
        fn FreeEnvironmentStringsW(block: *mut u16) -> i32;
    }

    /// Upper bound on UTF-16 code units scanned in a process environment block
    /// (4 MiB, 64x Windows' 32,767-char `CreateProcess` block limit and far
    /// below `isize::MAX / size_of::<u16>()`). If exceeded without a double-NUL
    /// terminator, callers fall back safely to `std::env::vars_os()`.
    pub(super) const MAX_ENV_BLOCK_UNITS: usize = 2 * 1024 * 1024;

    /// Owned view over a Windows UTF-16 environment block.
    pub(super) struct EnvBlock {
        ptr: *mut u16,
        len: Option<usize>,
        owned: bool,
    }

    impl EnvBlock {
        pub(super) fn read() -> Self {
            // SAFETY: `GetEnvironmentStringsW` takes no arguments and returns either null
            // or a caller-owned double-NUL-terminated UTF-16 snapshot block freed via
            // `FreeEnvironmentStringsW` in `Drop`.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ptr = unsafe { GetEnvironmentStringsW() };
            // SAFETY: `ptr` came directly from `GetEnvironmentStringsW` and is owned by `Self`.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { Self::from_raw_bounded(ptr, true, MAX_ENV_BLOCK_UNITS) }
        }

        /// Wraps a raw Windows environment block pointer with an explicit scan bound.
        ///
        /// # Safety
        /// `ptr` must be null or point to a readable UTF-16 allocation valid for
        /// at least `max_units` code units (or up to its terminating double-NUL
        /// within `max_units`) for the lifetime of this guard. When `owned` is true
        /// and `ptr` is non-null, `ptr` must have been returned by
        /// `GetEnvironmentStringsW`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        pub(super) unsafe fn from_raw_bounded(
            ptr: *mut u16,
            owned: bool,
            max_units: usize,
        ) -> Self {
            // Establish RAII ownership before scanning so `FreeEnvironmentStringsW`
            // runs even if measurement were ever interrupted.
            let mut block = Self {
                ptr,
                len: None,
                owned,
            };
            if ptr.is_null() || !ptr.is_aligned() {
                return block;
            }
            // SAFETY: `ptr` is non-null, aligned for `u16`, and readable within `max_units`
            // up to its terminating empty entry per caller contract.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            block.len = unsafe { measure_block_len_bounded(ptr, max_units) };
            block
        }

        /// Returns the validated UTF-16 environment block slice, or `None` if the
        /// block pointer was null/misaligned or lacked a double-NUL terminator
        /// within the safety bound (signalling safe `std::env::vars_os()` fallback).
        pub(super) fn as_slice(&self) -> Option<&[u16]> {
            let len = self.len?;
            if len == 0 {
                return Some(&[]);
            }
            // SAFETY: `self.ptr` was verified non-null and aligned in `from_raw_bounded`,
            // `len <= MAX_ENV_BLOCK_UNITS <= isize::MAX / size_of::<u16>()`, and all
            // `len` code units remain readable until `Drop` frees the block.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            Some(unsafe { std::slice::from_raw_parts(self.ptr, len) })
        }
    }

    impl Drop for EnvBlock {
        fn drop(&mut self) {
            if self.owned && !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by `GetEnvironmentStringsW` and is freed once.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let _ = unsafe { FreeEnvironmentStringsW(self.ptr) };
            }
        }
    }

    /// Measures the code-unit length up to the empty entry terminating a Windows
    /// environment block, returning `None` if `max_units` is reached first.
    ///
    /// # Safety
    /// `ptr` must be non-null, aligned for `u16`, and readable for up to
    /// `max_units` code units (or up to the terminating empty entry, whichever
    /// comes first).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe fn measure_block_len_bounded(ptr: *const u16, max_units: usize) -> Option<usize> {
        let mut i = 0usize;
        while i < max_units {
            // SAFETY: `i < max_units` and caller guarantees readability up to terminator/`max_units`.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { *ptr.add(i) } == 0 {
                return Some(i);
            }
            i += 1;
            while i < max_units {
                // SAFETY: `i < max_units` and within the current NUL-terminated entry.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let unit = unsafe { *ptr.add(i) };
                i += 1;
                if unit == 0 {
                    break;
                }
            }
        }
        None
    }
}

#[cfg(any(windows, test))]
fn parse_utf16_env_block(block: &[u16]) -> Vec<(String, String)> {
    let mut env_secrets = Vec::new();
    for entry in block.split(|&unit| unit == 0) {
        if entry.is_empty() || entry[0] == u16::from(b'=') {
            continue;
        }
        let Some(eq) = entry.iter().position(|&unit| unit == u16::from(b'=')) else {
            continue;
        };
        let name_units = &entry[..eq];
        if !is_secret_name_units(name_units) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            String::from_utf16(name_units),
            String::from_utf16(&entry[eq + 1..]),
        ) {
            add_value(&mut env_secrets, &name, &value, false);
        }
    }
    env_secrets
}

fn collect_env_secrets() -> Vec<(String, String)> {
    let mut env_secrets = Vec::new();
    for (name, value) in std::env::vars_os() {
        if !is_secret_name_units(name.as_encoded_bytes()) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (name.into_string(), value.into_string()) {
            add_value(&mut env_secrets, &name, &value, false);
        }
    }
    env_secrets
}

fn build_literal_regex(entries: &[(String, String)], size_limit: usize) -> Option<Regex> {
    let total_len: usize = entries.iter().map(|(_, v)| v.len() + 1).sum();
    let mut pattern = String::with_capacity(total_len + total_len / 4);
    for (idx, (_, value)) in entries.iter().enumerate() {
        if idx > 0 {
            pattern.push('|');
        }
        pattern.push_str(&regex::escape(value));
    }
    RegexBuilder::new(&pattern)
        .size_limit(size_limit)
        .build()
        .ok()
}

fn find_sequential(entries: &[(String, String)], text: &str) -> Option<String> {
    entries
        .iter()
        .find(|(_, value)| text.contains(value.as_str()))
        .map(|(label, _)| label.clone())
}

fn mask_sequential<'a>(entries: &[(String, String)], text: &'a str) -> Cow<'a, str> {
    let mut masked = Cow::Borrowed(text);
    for (_, value) in entries {
        if masked.contains(value.as_str()) {
            masked = Cow::Owned(masked.replace(value.as_str(), MASK));
        }
    }
    masked
}

impl CompiledSecrets {
    fn empty() -> Self {
        Self {
            entries: Vec::new(),
            matcher: SecretMatcher::Empty,
            max_len: 0,
            any_contains_star: false,
        }
    }

    fn build(
        env_secrets: &[(String, String)],
        registered: &[(String, String)],
        size_limit: usize,
    ) -> Self {
        let mut entries = Vec::with_capacity(env_secrets.len() + registered.len());
        entries.extend(env_secrets.iter().cloned());
        entries.extend(registered.iter().cloned());
        entries.sort_by(|(_, left), (_, right)| right.len().cmp(&left.len()).then(left.cmp(right)));
        entries.dedup_by(|(_, left), (_, right)| left == right);
        if entries.is_empty() {
            return Self::empty();
        }
        let max_len = entries[0].1.len();
        let any_contains_star = entries.iter().any(|(_, v)| v.as_bytes().contains(&b'*'));
        let matcher = match build_literal_regex(&entries, size_limit) {
            Some(re) => SecretMatcher::Regex(re),
            None => SecretMatcher::Fallback,
        };
        Self {
            entries,
            matcher,
            max_len,
            any_contains_star,
        }
    }

    fn find(&self, text: &str) -> Option<String> {
        if text.len() < MIN_SECRET_CHARS {
            return None;
        }
        match &self.matcher {
            SecretMatcher::Empty => None,
            SecretMatcher::Regex(re) => self.find_with_regex(re, text),
            SecretMatcher::Fallback => find_sequential(&self.entries, text),
        }
    }

    fn find_with_regex(&self, re: &Regex, text: &str) -> Option<String> {
        let first = re.find(text)?;
        let matched = first.as_str();
        let idx = self
            .entries
            .binary_search_by(|(_, candidate)| {
                matched
                    .len()
                    .cmp(&candidate.len())
                    .then_with(|| candidate.as_str().cmp(matched))
            })
            .expect("regex match must come from compiled secret entries");
        let tail = &text[first.start()..];
        for (label, value) in &self.entries[..idx] {
            if tail.contains(value.as_str()) {
                return Some(label.clone());
            }
        }
        Some(self.entries[idx].0.clone())
    }

    fn mask<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if text.len() < MIN_SECRET_CHARS {
            return Cow::Borrowed(text);
        }
        match &self.matcher {
            SecretMatcher::Empty => Cow::Borrowed(text),
            SecretMatcher::Regex(re) => self.mask_with_regex(re, text),
            SecretMatcher::Fallback => mask_sequential(&self.entries, text),
        }
    }

    fn mask_with_regex<'a>(&self, re: &Regex, text: &'a str) -> Cow<'a, str> {
        let Some(first) = re.find(text) else {
            return Cow::Borrowed(text);
        };
        if self.any_contains_star {
            return mask_sequential(&self.entries, text);
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        let mut next_match = Some(first);
        while let Some(m) = next_match {
            let start = cursor + m.start();
            let end = cursor + m.end();
            out.push_str(&text[cursor..start]);
            if let Some(cluster_end) = self.overlapping_cluster_end(re, text, start, end) {
                let masked_cluster = mask_sequential(&self.entries, &text[start..cluster_end]);
                out.push_str(&masked_cluster);
                cursor = cluster_end;
            } else {
                out.push_str(MASK);
                cursor = end;
            }
            next_match = re.find(&text[cursor..]);
        }
        out.push_str(&text[cursor..]);
        Cow::Owned(out)
    }

    fn overlapping_cluster_end(
        &self,
        re: &Regex,
        text: &str,
        start: usize,
        end: usize,
    ) -> Option<usize> {
        if self.entries.len() < 2 {
            return None;
        }
        let base_str = &text[start..end];
        let mut cluster_end = end;
        let mut overlapped = false;
        let mut probe = text.ceil_char_boundary(start + 1);
        while probe < cluster_end {
            let window_end =
                text.ceil_char_boundary(cluster_end.saturating_add(self.max_len).min(text.len()));
            let Some(m) = re.find(&text[probe..window_end]) else {
                break;
            };
            let m_start = probe + m.start();
            if m_start >= cluster_end {
                break;
            }
            let m_end = probe + m.end();
            if m_end > cluster_end {
                let m_str = &text[m_start..m_end];
                let higher_priority = m_str.len() > base_str.len()
                    || (m_str.len() == base_str.len() && m_str < base_str);
                if overlapped || higher_priority {
                    overlapped = true;
                    cluster_end = m_end;
                }
            }
            probe = text.ceil_char_boundary(m_start + 1);
        }
        overlapped.then_some(cluster_end)
    }

    fn collect_known_spans(&self, text: &str, spans: &mut Vec<(usize, usize)>) {
        let start_at = match &self.matcher {
            SecretMatcher::Empty => return,
            SecretMatcher::Regex(re) => {
                let Some(first) = re.find(text) else {
                    return;
                };
                first.start()
            }
            SecretMatcher::Fallback => 0,
        };
        let tail = &text[start_at..];
        for (_, value) in &self.entries {
            for (rel, _) in tail.match_indices(value.as_str()) {
                let start = start_at + rel;
                spans.push((start, start + value.len()));
            }
        }
    }
}

fn store_compiled_cache(
    cache: &mut SnapshotCache,
    env_secrets: Vec<(String, String)>,
    registered: &RegisteredStore,
) -> Arc<CompiledSecrets> {
    let compiled = Arc::new(CompiledSecrets::build(
        &env_secrets,
        &registered.entries,
        DEFAULT_MATCHER_SIZE_LIMIT,
    ));
    cache.initialized = true;
    cache.registered_version = registered.version;
    cache.env_secrets = env_secrets;
    cache.compiled = Arc::clone(&compiled);
    compiled
}

#[cfg(windows)]
fn compiled_secrets() -> Arc<CompiledSecrets> {
    let reg_ver = REGISTERED_VERSION.load(Ordering::Acquire);
    let block = win_env::EnvBlock::read();
    if let Some(slice) = block.as_slice() {
        let cache = CACHE.read_or_recover();
        if cache.initialized
            && cache.registered_version == reg_ver
            && cache.raw_env.as_slice() == slice
        {
            return Arc::clone(&cache.compiled);
        }
    }
    drop(block);
    refresh_cache_windows()
}

#[cfg(windows)]
fn refresh_cache_windows() -> Arc<CompiledSecrets> {
    let mut cache = CACHE.write_or_recover();
    let block = win_env::EnvBlock::read();
    let env_secrets = match block.as_slice() {
        Some(slice) => {
            cache.raw_env.clear();
            cache.raw_env.extend_from_slice(slice);
            parse_utf16_env_block(slice)
        }
        None => {
            cache.raw_env.clear();
            collect_env_secrets()
        }
    };
    let registered = REGISTERED.read_or_recover();
    if cache.initialized
        && cache.registered_version == registered.version
        && cache.env_secrets == env_secrets
    {
        return Arc::clone(&cache.compiled);
    }
    store_compiled_cache(&mut cache, env_secrets, &registered)
}

#[cfg(not(windows))]
fn compiled_secrets() -> Arc<CompiledSecrets> {
    let reg_ver = REGISTERED_VERSION.load(Ordering::Acquire);
    let env_secrets = collect_env_secrets();
    {
        let cache = CACHE.read_or_recover();
        if cache.initialized
            && cache.registered_version == reg_ver
            && cache.env_secrets == env_secrets
        {
            return Arc::clone(&cache.compiled);
        }
    }
    refresh_cache_unix()
}

#[cfg(not(windows))]
fn refresh_cache_unix() -> Arc<CompiledSecrets> {
    let mut cache = CACHE.write_or_recover();
    let env_secrets = collect_env_secrets();
    let registered = REGISTERED.read_or_recover();
    store_compiled_cache(&mut cache, env_secrets, &registered)
}

#[cfg(test)]
fn known() -> Vec<(String, String)> {
    compiled_secrets().entries.clone()
}

/// The label of a secret value that `text` contains, if any.
pub fn find(text: &str) -> Option<String> {
    if text.len() < MIN_SECRET_CHARS {
        return None;
    }
    compiled_secrets().find(text)
}

fn number_too_short(number: &serde_json::Number) -> bool {
    if let Some(u) = number.as_u64() {
        return u < 10_000_000;
    }
    if let Some(i) = number.as_i64() {
        return i > -1_000_000 && i < 10_000_000;
    }
    false
}

fn is_trivially_clean_json(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) => true,
        Value::String(text) => text.len() < MIN_SECRET_CHARS,
        Value::Number(number) => number_too_short(number),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
    }
}

fn walk_json(compiled: &CompiledSecrets, value: &Value) -> Option<String> {
    match value {
        Value::String(text) => compiled.find(text),
        Value::Number(number) => {
            if number_too_short(number) {
                None
            } else {
                compiled.find(&number.to_string())
            }
        }
        Value::Array(items) => items.iter().find_map(|item| walk_json(compiled, item)),
        Value::Object(map) => map
            .iter()
            .find_map(|(key, item)| compiled.find(key).or_else(|| walk_json(compiled, item))),
        Value::Null | Value::Bool(_) => None,
    }
}

fn find_in_json_with(compiled: &CompiledSecrets, value: &Value) -> Option<String> {
    if compiled.entries.is_empty() {
        return None;
    }
    walk_json(compiled, value)
}

/// The label of a secret value that any string, number or key in `value`
/// contains.
pub fn find_in_json(value: &Value) -> Option<String> {
    if is_trivially_clean_json(value) {
        return None;
    }
    find_in_json_with(&compiled_secrets(), value)
}

/// A JSON parse error by kind and position only. serde's own message quotes
/// the value it could not use, which in a credential file may be a token that
/// sits under no credential name and so was never registered.
pub fn json_error_at(error: &serde_json::Error) -> String {
    let kind = format!("{:?}", error.classify()).to_ascii_lowercase();
    format!(
        "{kind} error at line {}, column {}",
        error.line(),
        error.column()
    )
}

/// `text` with every known secret value replaced by [`MASK`].
pub fn mask(text: &str) -> Cow<'_, str> {
    if text.len() < MIN_SECRET_CHARS {
        return Cow::Borrowed(text);
    }
    compiled_secrets().mask(text)
}

fn form_prefix_match_len(text: &[u8], form: &str, pct_ci: bool) -> usize {
    let fb = form.as_bytes();
    let mut pct_left: u8 = 0;
    let mut matched = 0;
    for (&tb, &want) in text.iter().zip(fb.iter()) {
        let ok = if pct_ci && want == b'%' {
            pct_left = 2;
            tb == b'%'
        } else if pct_left > 0 {
            pct_left -= 1;
            tb.eq_ignore_ascii_case(&want)
        } else {
            tb == want
        };
        if !ok {
            break;
        }
        matched += 1;
    }
    form.floor_char_boundary(matched)
}

fn collect_form_spans(text: &str, form: &str, pct_ci: bool, spans: &mut Vec<(usize, usize)>) {
    let min_end = form.ceil_char_boundary(MIN_KEY_START_LEN.min(form.len()));
    let first = form.as_bytes()[0];
    let bytes = text.as_bytes();
    for (pos, _) in text.char_indices() {
        if bytes[pos] != first {
            continue;
        }
        let matched = form_prefix_match_len(&bytes[pos..], form, pct_ci);
        if matched >= min_end {
            spans.push((pos, pos + matched));
        }
    }
}

fn mask_spans(text: &str, mut spans: Vec<(usize, usize)>) -> String {
    spans.sort_unstable();
    let mut iter = spans.into_iter();
    let Some((mut cur_start, mut cur_end)) = iter.next() else {
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in iter {
        if start < cur_end {
            cur_end = cur_end.max(end);
        } else {
            out.push_str(&text[cursor..cur_start]);
            out.push_str(MASK);
            cursor = cur_end;
            (cur_start, cur_end) = (start, end);
        }
    }
    out.push_str(&text[cursor..cur_start]);
    out.push_str(MASK);
    out.push_str(&text[cur_end..]);
    out
}

/// As [`mask`], and with `key` masked too, also where JSON escapes its slashes or an address
/// percent-encodes it (hex digits matched without case): whole, or its start where `text` was cut
/// off inside it. A start shorter than [`MIN_KEY_START_LEN`] bytes is left, as is a `key` too
/// short or plain to be a secret.
#[must_use]
pub fn mask_with(text: &str, key: &str) -> String {
    if text.len() < MIN_SECRET_CHARS {
        return text.to_string();
    }
    let mut spans = Vec::new();
    compiled_secrets().collect_known_spans(text, &mut spans);
    let key = key.trim();
    if is_secret_value(key, true) {
        collect_form_spans(text, key, false, &mut spans);
        let escaped = key.replace('/', "\\/");
        if escaped != key {
            collect_form_spans(text, &escaped, false, &mut spans);
        }
        let encoded: String = url::form_urlencoded::byte_serialize(key.as_bytes()).collect();
        if encoded != key {
            collect_form_spans(text, &encoded, true, &mut spans);
        }
    }
    mask_spans(text, spans)
}

#[cfg(test)]
#[path = "secret_values_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "secret_values_env_tests.rs"]
mod env_tests;

#[cfg(test)]
#[path = "secret_values_matcher_tests.rs"]
mod matcher_tests;
