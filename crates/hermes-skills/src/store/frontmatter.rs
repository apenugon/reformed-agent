// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Skill YAML frontmatter parsing, rendering, validation, and bounded file I/O.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::skill::SkillError;

pub const MAX_SKILL_NAME_LENGTH: usize = 128;
pub(crate) const MAX_SKILL_META_BYTES: usize = 1024 * 1024;
const FRONTMATTER_CHUNK_BYTES: usize = 4096;

pub(super) fn read_open_file_bounded(
    file: fs::File,
    path: &Path,
    max_bytes: usize,
    buf: &mut Vec<u8>,
) -> Result<(), SkillError> {
    let meta_len = file
        .metadata()
        .map_err(|e| SkillError::Io(e.to_string()))?
        .len();
    let oversized = if meta_len > max_bytes as u64 {
        true
    } else {
        buf.clear();
        let limit = (max_bytes as u64).saturating_add(1);
        file.take(limit)
            .read_to_end(buf)
            .map_err(|e| SkillError::Io(e.to_string()))?;
        buf.len() > max_bytes
    };
    if oversized {
        return Err(SkillError::Io(format!(
            "file exceeds maximum size of {max_bytes} bytes: {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn read_regular_file_bounded_no_follow(
    path: &Path,
    max_bytes: usize,
) -> Result<String, SkillError> {
    let (file, _) = hermes_config::open_regular_file_no_follow(path, path)
        .map_err(|e| SkillError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    read_open_file_bounded(file, path, max_bytes, &mut buf)?;
    String::from_utf8(buf).map_err(|e| SkillError::Io(e.to_string()))
}

pub(super) async fn run_blocking_io<T, F>(label: &str, f: F) -> Result<T, SkillError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, SkillError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| SkillError::Io(format!("{label}: {e}")))?
}

pub(super) async fn read_skill_file_bounded(path: &Path) -> Result<String, SkillError> {
    let owned = path.to_path_buf();
    run_blocking_io("skill read worker failed", move || {
        read_regular_file_bounded_no_follow(&owned, MAX_SKILL_META_BYTES)
    })
    .await
}

pub(super) fn write_skill_file_no_follow(path: &Path, bytes: &[u8]) -> Result<(), SkillError> {
    if bytes.len() > MAX_SKILL_META_BYTES {
        return Err(SkillError::GuardViolation(
            "SKILL.md exceeds the 1 MiB read limit".into(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SkillError::GuardViolation(format!(
                "refusing to overwrite symlink skill file: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(SkillError::Io(format!(
                "skill file path is not a regular file: {}",
                path.display()
            )));
        }
    }
    hermes_config::atomic_write_bytes_no_follow(path, bytes, None)
        .map_err(|e| SkillError::Io(e.to_string()))
}

/// Synchronous containment check shared by async loads and blocking scans.
pub(super) fn contained_skill_file_sync(
    dir: &Path,
    root: &Path,
) -> Result<Option<PathBuf>, SkillError> {
    let is_symlink = |path: &Path| {
        fs::symlink_metadata(path)
            .map(|meta| meta.file_type().is_symlink())
            .map_err(|e| SkillError::Io(e.to_string()))
    };
    let boundary = if is_symlink(dir)? {
        fs::canonicalize(dir).map_err(|e| SkillError::Io(e.to_string()))?
    } else {
        root.to_path_buf()
    };
    let file = dir.join("SKILL.md");
    let real = fs::canonicalize(&file).map_err(|e| SkillError::Io(e.to_string()))?;
    if is_symlink(&file)? || !real.starts_with(&boundary) {
        let dir_display = dir.display();
        tracing::warn!("Skipping linked skill file or one outside its boundary: {dir_display}");
        return Ok(None);
    }
    Ok(Some(real))
}

/// The real path of `dir/SKILL.md` when it resolves inside its boundary:
/// the link target when the skill folder `dir` is itself a symlink or
/// junction (std reports a junction as a symlink), otherwise the
/// canonical skills root. `None` when it escapes or `SKILL.md` is itself a
/// link, which the skill name reader refuses too.
pub(super) async fn contained_skill_file(
    dir: &Path,
    root: &Path,
) -> Result<Option<PathBuf>, SkillError> {
    let (dir, root) = (dir.to_path_buf(), root.to_path_buf());
    run_blocking_io("skill boundary check failed", move || {
        contained_skill_file_sync(&dir, &root)
    })
    .await
}

/// The frontmatter we write into / parse from `SKILL.md`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(super) struct SkillFrontmatter {
    pub(super) name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) version: Option<String>,
}

fn extract_single_segment(trimmed: &str, field: &str) -> Result<String, SkillError> {
    let mut comps = Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(seg)), None) => Ok(seg.to_string_lossy().to_string()),
        _ => Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: path traversal or separators are not allowed"
        ))),
    }
}

fn is_valid_segment_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')
}

fn check_segment_chars(segment: &str, field: &str, new_folder: bool) -> Result<(), SkillError> {
    if segment.starts_with('.') {
        return Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: hidden path segments are not allowed"
        )));
    }
    if segment.starts_with('-') {
        return Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: leading '-' is not allowed"
        )));
    }
    if !segment.chars().all(is_valid_segment_char) {
        return Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: use lowercase letters, digits, '-', '_' or '.'"
        )));
    }
    // Windows drops trailing dots. Elsewhere, retain exact lookup of old folders.
    if (new_folder || cfg!(windows)) && segment.ends_with('.') {
        return Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: trailing '.' is not allowed"
        )));
    }
    Ok(())
}

/// Validate a skill path segment (`name` / `category`) to prevent path traversal.
pub(super) fn validate_segment(
    value: &str,
    field: &str,
    new_folder: bool,
) -> Result<String, SkillError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: value must be non-empty"
        )));
    }
    if trimmed.len() > MAX_SKILL_NAME_LENGTH {
        return Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: value exceeds {MAX_SKILL_NAME_LENGTH} chars"
        )));
    }
    let segment = extract_single_segment(trimmed, field)?;
    check_segment_chars(&segment, field, new_folder)?;
    Ok(segment)
}

/// Validate a segment for a new skill folder. Beyond `validate_segment`, it
/// refuses names Windows opens as a device. Lookups keep `validate_segment`,
/// so a skill saved under such a name before this check still loads and
/// deletes.
pub(super) fn validate_new_segment(value: &str, field: &str) -> Result<String, SkillError> {
    let segment = validate_segment(value, field, true)?;
    let base = segment.split('.').next().unwrap_or_default();
    if matches!(base, "con" | "prn" | "aux" | "nul")
        || (base.len() == 4
            && (base.starts_with("com") || base.starts_with("lpt"))
            && base.as_bytes()[3].is_ascii_digit())
    {
        return Err(SkillError::GuardViolation(format!(
            "Invalid skill {field}: {base} is a reserved Windows device name"
        )));
    }
    Ok(segment)
}

/// Write a `SKILL.md` file with frontmatter + content.
pub(super) fn render_skill_file(fm: &SkillFrontmatter, content: &str) -> String {
    let yaml = serde_yaml::to_string(fm).unwrap_or_default();
    // serde_yaml adds a leading "---\n" we need to strip the first line
    // and add our own delimiters.
    let yaml_body = yaml.trim_start_matches("---\n").trim_end();
    format!("---\n{}\n---\n{}", yaml_body, content)
}

fn is_yaml_reserved_word(s: &str) -> bool {
    matches!(s.len(), 1..=5)
        && ["true", "false", "null", "yes", "no", "on", "off", "y", "n"]
            .iter()
            .any(|kw| s.eq_ignore_ascii_case(kw))
}

fn parse_plain_yaml_value(raw: &str) -> Option<&str> {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        let inner = &raw[1..raw.len() - 1];
        return inner
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b'\'')
            .then_some(inner);
    }
    let first = *raw.as_bytes().first()?;
    if !first.is_ascii_alphabetic() || is_yaml_reserved_word(raw) {
        return None;
    }
    let valid_chars = raw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b' ' | b'-' | b'_' | b'.' | b'/' | b'(' | b')' | b':')
    });
    (valid_chars && !raw.ends_with(':') && !raw.contains(": ")).then_some(raw)
}

fn parse_plain_yaml_line(line: &str) -> Option<(&str, &str)> {
    if line.starts_with([' ', '\t']) {
        return None;
    }
    let (key, rest) = line.split_once(": ")?;
    let valid_key = !key.is_empty()
        && key.as_bytes()[0].is_ascii_alphabetic()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !is_yaml_reserved_word(key);
    if !valid_key {
        return None;
    }
    let val = parse_plain_yaml_value(rest.trim_matches(' '))?;
    Some((key, val))
}

fn try_parse_plain_yaml_entries<'a>(
    yaml: &'a str,
    out: &mut [(&'a str, &'a str); 12],
) -> Option<usize> {
    let mut count = 0usize;
    for raw_line in yaml.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.bytes().all(|b| b == b' ') {
            continue;
        }
        let (key, val) = parse_plain_yaml_line(line)?;
        if count >= out.len() || out[..count].iter().any(|(seen, _)| *seen == key) {
            return None;
        }
        out[count] = (key, val);
        count += 1;
    }
    Some(count)
}

fn parse_frontmatter_yaml(yaml_str: &str) -> Result<SkillFrontmatter, SkillError> {
    let mut entries = [("", ""); 12];
    if let Some(count) = try_parse_plain_yaml_entries(yaml_str, &mut entries) {
        let (mut name, mut category, mut description, mut version) = (None, None, None, None);
        for &(key, val) in &entries[..count] {
            match key {
                "name" => name = Some(val.to_string()),
                "category" => category = Some(val.to_string()),
                "description" => description = Some(val.to_string()),
                "version" => version = Some(val.to_string()),
                _ => {}
            }
        }
        if let Some(name) = name {
            return Ok(SkillFrontmatter {
                name,
                category,
                description,
                version,
            });
        }
    }
    serde_yaml::from_str(yaml_str).map_err(|e| SkillError::Parse(e.to_string()))
}

fn extract_skill_name_from_yaml(yaml_str: &str) -> Option<String> {
    let mut entries = [("", ""); 12];
    if let Some(count) = try_parse_plain_yaml_entries(yaml_str, &mut entries) {
        return entries[..count]
            .iter()
            .find(|(key, _)| *key == "name")
            .map(|(_, val)| val.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_string);
    }
    serde_yaml::from_str::<Value>(yaml_str)
        .ok()
        .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_trimmed_frontmatter_yaml(raw: &str) -> Option<&str> {
    let rest = raw.trim_start().strip_prefix("---")?;
    let end = rest.find("\n---")?;
    Some(&rest[..end])
}

fn try_first_chunk_yaml(slice: &[u8], eof: bool) -> Result<Option<&str>, ()> {
    let ws = slice
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    let tail = &slice[ws..];
    if let Some(after) = tail.strip_prefix(b"---") {
        return match after.windows(4).position(|w| w == b"\n---") {
            Some(rel) => std::str::from_utf8(&after[..rel]).map(Some).map_err(|_| ()),
            None => Err(()),
        };
    }
    let definite_non_frontmatter = tail
        .first()
        .is_some_and(|&b| b < 0x80 && (b != b'-' || tail.len() >= 3));
    if definite_non_frontmatter || eof {
        return Ok(None);
    }
    Err(())
}

pub(crate) fn split_work_chunks<T>(items: Vec<T>, max_workers: usize) -> Vec<Vec<T>> {
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, max_workers)
        .min(items.len());
    let chunk_size = items.len().div_ceil(workers);
    let mut iter = items.into_iter();
    let mut chunks = Vec::with_capacity(workers);
    while iter.len() > 0 {
        chunks.push(iter.by_ref().take(chunk_size).collect());
    }
    chunks
}

/// Reads only the frontmatter `name` field from `path` without loading the
/// skill body and without following symlinks.
pub(crate) fn read_frontmatter_skill_name_no_follow(
    path: &Path,
    max_bytes: usize,
) -> Option<String> {
    let (mut file, _) = hermes_config::open_regular_file_no_follow(path, path).ok()?;
    if file.metadata().ok()?.len() > max_bytes as u64 {
        return None;
    }
    let mut chunk = [0u8; FRONTMATTER_CHUNK_BYTES];
    let first_n = file.read(&mut chunk).ok()?;
    if let Ok(found) = try_first_chunk_yaml(&chunk[..first_n], first_n == 0) {
        return found.and_then(extract_skill_name_from_yaml);
    }
    let mut buf = Vec::with_capacity(first_n.saturating_mul(2).max(FRONTMATTER_CHUNK_BYTES));
    buf.extend_from_slice(&chunk[..first_n]);
    let limit = (max_bytes as u64)
        .saturating_add(1)
        .saturating_sub(first_n as u64);
    file.take(limit).read_to_end(&mut buf).ok()?;
    let raw = std::str::from_utf8(&buf)
        .ok()
        .filter(|_| buf.len() <= max_bytes)?;
    extract_trimmed_frontmatter_yaml(raw).and_then(extract_skill_name_from_yaml)
}

/// Parse a `SKILL.md` file, extracting frontmatter and body.
pub(super) fn parse_skill_file(raw: &str) -> Result<(SkillFrontmatter, String), SkillError> {
    if !raw.starts_with("---") {
        return Err(SkillError::Parse(
            "Skill file must start with YAML frontmatter".to_string(),
        ));
    }

    let rest = &raw[3..];
    let end = rest
        .find("\n---")
        .ok_or_else(|| SkillError::Parse("Missing closing --- in frontmatter".to_string()))?;

    let yaml_str = &rest[..end];
    let body_start = end + 4;
    let body = rest[body_start..].trim_start_matches('\n').to_string();
    let fm = parse_frontmatter_yaml(yaml_str)?;
    Ok((fm, body))
}

pub(super) fn parse_skill_frontmatter_only(raw: &str) -> Result<SkillFrontmatter, SkillError> {
    let rest = raw.strip_prefix("---").ok_or_else(|| {
        SkillError::Parse("Skill file must start with YAML frontmatter".to_string())
    })?;
    let end = rest
        .find("\n---")
        .ok_or_else(|| SkillError::Parse("Missing closing --- in frontmatter".to_string()))?;
    parse_frontmatter_yaml(&rest[..end])
}
