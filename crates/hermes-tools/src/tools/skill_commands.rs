// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Skill slash-command support.
//!
//! Skills can declare `/command` handlers in their frontmatter. This module
//! provides a registry that maps slash commands to skills, enabling users to
//! invoke skill-provided functionality directly from the REPL.

use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use hermes_core::Skill;
use hermes_skills::{RevokedInstalls, SkillGuard};
use serde_json::Value;

use super::skill_utils::{parse_frontmatter, SkillInfo};

#[cfg(test)]
mod perf_tests;

// ---------------------------------------------------------------------------
// SkillCommand
// ---------------------------------------------------------------------------

/// A slash command defined by a skill.
#[derive(Debug, Clone)]
pub struct SkillCommand {
    /// The command name without the `/` prefix (e.g. "plan", "review").
    pub name: String,
    /// Description shown in help output.
    pub description: String,
    /// The skill that owns this command.
    pub skill_name: String,
    /// Template content to inject when the command is invoked.
    /// May contain `{args}` placeholder for user-provided arguments.
    pub template: String,
}

// ---------------------------------------------------------------------------
// SkillCommandRegistry
// ---------------------------------------------------------------------------

/// Registry of slash commands contributed by skills.
pub struct SkillCommandRegistry {
    commands: HashMap<String, SkillCommand>,
}

/// Runtime configuration for resolving installed skills as slash commands.
#[derive(Debug, Clone)]
pub struct SkillCommandResolverConfig {
    /// Skill roots to scan. Each root may contain nested `SKILL.md` files.
    pub roots: Vec<PathBuf>,
    /// Optional allow-list of skill names or command slugs.
    pub enabled: Vec<String>,
    /// Optional deny-list of skill names or command slugs.
    pub disabled: Vec<String>,
    /// Platform label used for skill frontmatter filtering.
    pub platform: Option<String>,
}

impl Default for SkillCommandResolverConfig {
    fn default() -> Self {
        Self {
            roots: default_skill_roots(),
            enabled: Vec::new(),
            disabled: Vec::new(),
            platform: Some(std::env::consts::OS.to_string()),
        }
    }
}

/// Resolved installed-skill slash invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillSlashInvocation {
    /// Canonical command key, including leading slash.
    pub command: String,
    /// Skill name from frontmatter or the skill directory.
    pub skill_name: String,
    /// Short description from frontmatter, if present.
    pub description: String,
    /// Path to the resolved `SKILL.md`.
    pub skill_md_path: PathBuf,
    /// User message content to send into the agent loop.
    pub message: String,
}

/// One installed skill command discovered during a refresh/snapshot pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillSlashCommandEntry {
    /// Canonical command key, including leading slash.
    pub command: String,
    /// Skill name from frontmatter or the skill directory.
    pub skill_name: String,
    /// Short description from frontmatter, if present.
    pub description: String,
    /// Path to the resolved `SKILL.md`.
    pub skill_md_path: PathBuf,
    /// Security rejection text when the skill was blocked.
    pub blocked_reason: Option<String>,
}

/// Snapshot of installed skill slash commands visible to the current runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillSlashCommandSnapshot {
    /// Skill roots scanned for nested `SKILL.md` files.
    pub roots: Vec<PathBuf>,
    /// Safe commands available for slash invocation.
    pub available: Vec<SkillSlashCommandEntry>,
    /// Matching skills blocked by the security gate.
    pub blocked: Vec<SkillSlashCommandEntry>,
    /// Skills skipped by platform, enable/disable filters, empty slugs, or duplicate commands.
    pub skipped: usize,
}

impl SkillCommandRegistry {
    pub fn new() -> Self {
        Self {
            commands: HashMap::new(),
        }
    }

    /// Register a single skill command.
    pub fn register(&mut self, cmd: SkillCommand) {
        self.commands.insert(cmd.name.clone(), cmd);
    }

    /// Look up a command by name.
    pub fn get(&self, name: &str) -> Option<&SkillCommand> {
        self.commands.get(name)
    }

    /// List all registered skill commands.
    pub fn list(&self) -> Vec<&SkillCommand> {
        self.commands.values().collect()
    }

    /// Return command names for auto-complete.
    pub fn command_names(&self) -> Vec<String> {
        self.commands.keys().map(|k| format!("/{}", k)).collect()
    }

    /// Number of registered commands.
    pub fn len(&self) -> usize {
        self.commands.len()
    }

    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }
}

impl Default for SkillCommandRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Default installed skill roots shared by CLI and gateway surfaces.
pub fn default_skill_roots() -> Vec<PathBuf> {
    let mut roots = vec![hermes_config::skills_dir()];
    if let Some(home) = hermes_config::paths::account_home_dir() {
        roots.push(home.join(".hermes").join("skills"));
    }
    roots.sort();
    roots.dedup();
    roots
}

fn normalize_selector(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('/')
        .replace(['_', ' '], "-")
        .to_ascii_lowercase()
}

fn slugify_skill_command_name(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in name.trim().chars() {
        let next = if ch.is_ascii_alphanumeric() {
            Some(ch.to_ascii_lowercase())
        } else if matches!(ch, '-' | '_' | ' ') {
            Some('-')
        } else {
            None
        };
        let Some(ch) = next else {
            continue;
        };
        if ch == '-' {
            if out.is_empty() || last_dash {
                continue;
            }
            last_dash = true;
        } else {
            last_dash = false;
        }
        out.push(ch);
    }
    out.trim_matches('-').to_string()
}

fn selector_set(values: &[String]) -> HashSet<String> {
    values
        .iter()
        .map(|value| normalize_selector(value))
        .filter(|value| !value.is_empty())
        .collect()
}

const FRONTMATTER_CHUNK_BYTES: usize = 4096;

enum PlatformRule {
    Any,
    Single(String),
    List(Vec<String>),
}

impl PlatformRule {
    fn from_value(value: Option<&Value>) -> Self {
        match value {
            Some(Value::String(s)) => Self::Single(s.clone()),
            Some(Value::Array(arr)) => Self::List(
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
            ),
            _ => Self::Any,
        }
    }

    fn matches(&self, lower_aliases: &[String]) -> bool {
        match self {
            Self::Any => true,
            Self::Single(p) => {
                let p = p.to_lowercase();
                p == "all" || p == "*" || lower_aliases.iter().any(|a| a == &p)
            }
            Self::List(items) => items.iter().any(|item| {
                let item = item.to_lowercase();
                lower_aliases.iter().any(|a| a == &item)
            }),
        }
    }
}

struct SkillHeader {
    name: String,
    path: PathBuf,
    description: String,
    platform: PlatformRule,
}

fn should_skip_scan_dir(dirname: &str) -> bool {
    dirname.starts_with('.')
        || matches!(
            dirname,
            "node_modules" | "site-packages" | "__pycache__" | "venv" | ".venv" | "target"
        )
}

fn is_plain_header_token(text: &str) -> bool {
    let Some(&first) = text.as_bytes().first() else {
        return false;
    };
    let reserved = matches!(text.len(), 1..=5)
        && matches!(
            text.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "y" | "n"
        );
    first.is_ascii_alphabetic()
        && !reserved
        && !text.ends_with(':')
        && !text.contains(": ")
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b' ' | b'-' | b'_' | b'.' | b'/' | b'(' | b')' | b':')
        })
}

fn parse_simple_header_fields(yaml: &str) -> Option<(Option<&str>, Option<&str>, Option<&str>)> {
    let mut keys: Vec<&str> = Vec::new();
    let (mut name, mut desc, mut plat) = (None, None, None);
    for line in yaml.lines() {
        if line.bytes().all(|b| b == b' ') {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return None;
        }
        let (k, raw_v) = line.split_once(": ")?;
        if !k
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || !is_plain_header_token(k)
            || keys.contains(&k)
        {
            return None;
        }
        let v = raw_v.trim_matches(' ');
        if !is_plain_header_token(v) {
            return None;
        }
        keys.push(k);
        match k {
            "name" => name = Some(v),
            "description" => desc = Some(v),
            "platform" => plat = Some(v),
            _ => {}
        }
    }
    Some((name, desc, plat))
}

fn read_header_prefix(
    mut file: std::fs::File,
    buf: &mut Vec<u8>,
) -> Option<Option<(usize, usize)>> {
    buf.clear();
    let mut chunk = [0u8; FRONTMATTER_CHUNK_BYTES];
    let first_n = file.read(&mut chunk).ok()?;
    buf.extend_from_slice(&chunk[..first_n]);
    let ws = buf
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    if let Some(after) = buf[ws..].strip_prefix(b"---") {
        if let Some(rel) = after.windows(4).position(|w| w == b"\n---") {
            let end = ws + 3 + rel;
            std::str::from_utf8(&buf[ws + 3..end]).ok()?;
            return Some(Some((ws, end)));
        }
    } else if buf
        .get(ws)
        .is_some_and(|&b| b < 0x80 && (b != b'-' || buf.len() - ws >= 3))
    {
        return Some(None);
    }
    file.read_to_end(buf).ok()?;
    let text = std::str::from_utf8(buf).ok()?;
    let lead = text.len() - text.trim_start().len();
    let Some(after) = text[lead..].strip_prefix("---") else {
        return Some(None);
    };
    let Some(rel) = after.find("\n---") else {
        return Some(None);
    };
    Some(Some((lead, lead + 3 + rel)))
}

fn parse_skill_header(
    file: std::fs::File,
    path: PathBuf,
    buf: &mut Vec<u8>,
) -> Option<SkillHeader> {
    let dirname = path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_string();
    let Some((open_pos, yaml_end)) = read_header_prefix(file, buf)? else {
        return Some(SkillHeader {
            name: dirname,
            path,
            description: String::new(),
            platform: PlatformRule::Any,
        });
    };
    let yaml = std::str::from_utf8(&buf[open_pos + 3..yaml_end]).ok()?;
    if let Some((name, desc, plat)) = parse_simple_header_fields(yaml) {
        return Some(SkillHeader {
            name: name
                .filter(|v| !v.trim().is_empty())
                .map_or(dirname, str::to_string),
            path,
            description: desc.unwrap_or_default().to_string(),
            platform: plat.map_or(PlatformRule::Any, |p| PlatformRule::Single(p.to_string())),
        });
    }
    let (fm, _) = parse_frontmatter(std::str::from_utf8(&buf[..yaml_end + 4]).ok()?);
    let str_field = |k: &str| fm.get(k).and_then(Value::as_str);
    Some(SkillHeader {
        name: str_field("name")
            .filter(|v| !v.trim().is_empty())
            .map_or(dirname, str::to_string),
        path,
        description: str_field("description").unwrap_or_default().to_string(),
        platform: PlatformRule::from_value(fm.get("platform")),
    })
}

fn collect_child_dirs(current: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for entry in std::fs::read_dir(current).into_iter().flatten().flatten() {
        let path = entry.path();
        let is_dir = entry
            .file_type()
            .map(|ft| ft.is_dir() || (ft.is_symlink() && path.is_dir()))
            .unwrap_or(false);
        if is_dir {
            dirs.push(path);
        }
    }
    dirs
}

fn inspect_candidate_dir(
    current: PathBuf,
    buf: &mut Vec<u8>,
) -> (Option<SkillHeader>, Option<PathBuf>) {
    let skill_md = current.join("SKILL.md");
    match std::fs::File::open(&skill_md) {
        Ok(file) => (parse_skill_header(file, current, buf), None),
        Err(err) if err.kind() != ErrorKind::NotFound && skill_md.exists() => (None, None),
        Err(_) => (None, Some(current)),
    }
}

fn partition_work<T>(mut items: Vec<T>, cap: usize) -> Vec<Vec<T>> {
    let n = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, cap)
        .min(items.len());
    let step = items.len().div_ceil(n);
    let mut groups = Vec::with_capacity(n);
    while !items.is_empty() {
        let take = step.min(items.len());
        groups.push(items.drain(..take).collect());
    }
    groups
}

fn scan_dir_group(group: Vec<PathBuf>) -> (Vec<SkillHeader>, Vec<PathBuf>) {
    let mut buf = Vec::with_capacity(FRONTMATTER_CHUNK_BYTES);
    let (mut headers, mut subdirs) = (Vec::new(), Vec::new());
    for path in group {
        let (header, next_dir) = inspect_candidate_dir(path, &mut buf);
        if let Some(h) = header {
            headers.push(h);
        }
        if let Some(d) = next_dir {
            subdirs.push(d);
        }
    }
    (headers, subdirs)
}

fn scan_dirs_parallel(dirs: Vec<PathBuf>) -> (Vec<SkillHeader>, Vec<PathBuf>) {
    let groups = partition_work(dirs, 12);
    let parts: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = groups
            .into_iter()
            .map(|group| scope.spawn(move || scan_dir_group(group)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let (mut headers, mut subdirs) = (Vec::new(), Vec::new());
    for (hs, ds) in parts {
        headers.extend(hs);
        subdirs.extend(ds);
    }
    (headers, subdirs)
}

fn filtered_child_dirs(current: &Path) -> Vec<PathBuf> {
    collect_child_dirs(current)
        .into_iter()
        .filter(|child| {
            let name = child
                .file_name()
                .and_then(|v| v.to_str())
                .unwrap_or_default();
            !should_skip_scan_dir(name)
        })
        .collect()
}

fn visit_skill_headers<F>(roots: &[PathBuf], mut on_header: F)
where
    F: FnMut(SkillHeader),
{
    let mut buf = Vec::with_capacity(FRONTMATTER_CHUNK_BYTES);
    for dir in roots {
        if !dir.is_dir() {
            continue;
        }
        let (root_header, root_next) = inspect_candidate_dir(dir.clone(), &mut buf);
        if let Some(h) = root_header {
            on_header(h);
            continue;
        }
        let mut stack: Vec<PathBuf> = root_next.into_iter().collect();
        while let Some(current) = stack.pop() {
            let children = filtered_child_dirs(&current);
            let (headers, subdirs) = if children.len() < 8 {
                let (mut hs, mut ds) = (Vec::new(), Vec::new());
                for child in children {
                    let (h, d) = inspect_candidate_dir(child, &mut buf);
                    hs.extend(h);
                    ds.extend(d);
                }
                (hs, ds)
            } else {
                scan_dirs_parallel(children)
            };
            headers.into_iter().for_each(&mut on_header);
            stack.extend(subdirs);
        }
    }
}

fn strip_frontmatter_in_place(mut content: String) -> String {
    let lead = content.len() - content.trim_start().len();
    let Some(after_first) = content[lead..].strip_prefix("---") else {
        return content;
    };
    let Some(end_idx) = after_first.find("\n---") else {
        return content;
    };
    let mut body_start = lead + 3 + end_idx + 4;
    while content.as_bytes().get(body_start) == Some(&b'\n') {
        body_start += 1;
    }
    content.drain(..body_start);
    content
}

fn skill_allowed_sets(
    skill_name: &str,
    command_slug: &str,
    enabled: &HashSet<String>,
    disabled: &HashSet<String>,
) -> bool {
    let name_key = normalize_selector(skill_name);
    let cmd_key = normalize_selector(command_slug);
    if disabled.contains(&name_key) || disabled.contains(&cmd_key) {
        return false;
    }
    enabled.is_empty() || enabled.contains(&name_key) || enabled.contains(&cmd_key)
}

fn platform_aliases(platform: Option<&str>) -> Vec<String> {
    let raw = platform
        .unwrap_or(std::env::consts::OS)
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "macos" | "darwin" => vec!["macos".to_string(), "darwin".to_string()],
        "windows" | "win32" => vec!["windows".to_string(), "win32".to_string()],
        "linux" => vec!["linux".to_string()],
        "" => vec![std::env::consts::OS.to_string()],
        other => vec![other.to_string()],
    }
}

fn lower_platform_aliases(platform: Option<&str>) -> Vec<String> {
    platform_aliases(platform)
        .into_iter()
        .map(|alias| alias.to_lowercase())
        .collect()
}

fn header_command_entry(
    header: SkillHeader,
    slug: &str,
    blocked_reason: Option<String>,
) -> SkillSlashCommandEntry {
    SkillSlashCommandEntry {
        command: format!("/{slug}"),
        skill_name: header.name,
        description: header.description,
        skill_md_path: header.path.join("SKILL.md"),
        blocked_reason,
    }
}

fn gate_one_candidate(
    header: SkillHeader,
    slug: String,
    guard: &SkillGuard,
) -> Option<(bool, SkillSlashCommandEntry)> {
    let skill_md_path = header.path.join("SKILL.md");
    let content = std::fs::read_to_string(&skill_md_path).ok()?;
    let body = strip_frontmatter_in_place(content);
    let probe = Skill {
        name: header.name,
        content: body,
        category: Some("external".to_string()),
        description: None,
    };
    let blocked_reason = guard
        .scan_security_only(&probe)
        .err()
        .map(|e| e.to_string());
    let is_available = blocked_reason.is_none();
    let entry = SkillSlashCommandEntry {
        command: format!("/{slug}"),
        skill_name: probe.name,
        description: header.description,
        skill_md_path,
        blocked_reason,
    };
    Some((is_available, entry))
}

fn gate_candidates_parallel(
    candidates: Vec<(SkillHeader, String)>,
    guard: &SkillGuard,
) -> Vec<(bool, SkillSlashCommandEntry)> {
    let groups = partition_work(candidates, 16);
    std::thread::scope(|scope| {
        let handles: Vec<_> = groups
            .into_iter()
            .map(|group| {
                scope.spawn(move || {
                    group
                        .into_iter()
                        .filter_map(|(h, s)| gate_one_candidate(h, s, guard))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

fn gate_candidates(
    candidates: Vec<(SkillHeader, String)>,
    guard: &SkillGuard,
    available: &mut Vec<SkillSlashCommandEntry>,
    blocked: &mut Vec<SkillSlashCommandEntry>,
) {
    let outcomes = if candidates.len() < 4 {
        candidates
            .into_iter()
            .filter_map(|(header, slug)| gate_one_candidate(header, slug, guard))
            .collect()
    } else {
        gate_candidates_parallel(candidates, guard)
    };
    for (is_available, entry) in outcomes {
        if is_available {
            available.push(entry);
        } else {
            blocked.push(entry);
        }
    }
}

fn collect_snapshot_candidates(
    headers: Vec<SkillHeader>,
    config: &SkillCommandResolverConfig,
    revoked: &RevokedInstalls,
    blocked: &mut Vec<SkillSlashCommandEntry>,
) -> (Vec<(SkillHeader, String)>, usize) {
    let aliases = lower_platform_aliases(config.platform.as_deref());
    let enabled = selector_set(&config.enabled);
    let disabled = selector_set(&config.disabled);
    let mut seen_slugs = HashSet::new();
    let mut to_scan = Vec::new();
    let mut skipped = 0usize;
    for header in headers {
        if !header.platform.matches(&aliases) {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let slug = slugify_skill_command_name(&header.name);
        if let Some(refusal) = revoked.refusal(&header.path) {
            blocked.push(header_command_entry(header, &slug, Some(refusal.into())));
            continue;
        }
        // Invocation stops at the first matching slug even when that skill is disabled.
        if slug.is_empty()
            || !seen_slugs.insert(slug.clone())
            || !skill_allowed_sets(&header.name, &slug, &enabled, &disabled)
        {
            skipped = skipped.saturating_add(1);
            continue;
        }
        to_scan.push((header, slug));
    }
    (to_scan, skipped)
}

/// Scan installed skills and report the slash commands currently visible.
///
/// This is intentionally a snapshot, not a cache invalidation hook. Dynamic
/// installed-skill slash commands are resolved from disk each time they are
/// invoked; `/reload skills` uses this to provide user-visible confirmation and
/// to queue an agent-visible note for the next turn.
pub fn installed_skill_slash_command_snapshot(
    config: &SkillCommandResolverConfig,
) -> SkillSlashCommandSnapshot {
    let mut available = Vec::new();
    let mut blocked = Vec::new();
    let revoked = RevokedInstalls::read(&config.roots);
    let guard = SkillGuard::for_loaded_skills();

    let mut headers = Vec::new();
    visit_skill_headers(&config.roots, |header| headers.push(header));
    headers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));

    let (to_scan, skipped) = collect_snapshot_candidates(headers, config, &revoked, &mut blocked);
    gate_candidates(to_scan, &guard, &mut available, &mut blocked);
    available.sort_by(|a, b| a.command.cmp(&b.command));
    blocked.sort_by(|a, b| a.command.cmp(&b.command));

    SkillSlashCommandSnapshot {
        roots: config.roots.clone(),
        available,
        blocked,
        skipped,
    }
}

/// Render a concise `/reload skills` reply for CLI/gateway users.
pub fn render_skill_slash_command_snapshot(snapshot: &SkillSlashCommandSnapshot) -> String {
    let mut out = format!(
        "Reloaded installed skill commands: available={} blocked={} skipped={}.\nDynamic SKILL.md slash commands are scanned live; no prompt cache was invalidated.",
        snapshot.available.len(),
        snapshot.blocked.len(),
        snapshot.skipped
    );
    if !snapshot.available.is_empty() {
        let commands = snapshot
            .available
            .iter()
            .map(|entry| format!("{} ({})", entry.command, entry.skill_name))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str("\nAvailable: ");
        out.push_str(&commands);
    }
    if !snapshot.blocked.is_empty() {
        let blocked = snapshot
            .blocked
            .iter()
            .map(|entry| format!("{} ({})", entry.command, entry.skill_name))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str("\nBlocked by security policy: ");
        out.push_str(&blocked);
    }
    out
}

/// Build the one-shot system note queued after `/reload skills`.
pub fn build_skill_reload_system_note(snapshot: &SkillSlashCommandSnapshot) -> String {
    let available = if snapshot.available.is_empty() {
        "none".to_string()
    } else {
        snapshot
            .available
            .iter()
            .map(|entry| format!("{} ({})", entry.command, entry.skill_name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let blocked = if snapshot.blocked.is_empty() {
        "none".to_string()
    } else {
        snapshot
            .blocked
            .iter()
            .map(|entry| format!("{} ({})", entry.command, entry.skill_name))
            .collect::<Vec<_>>()
            .join(", ")
    };

    format!(
        "[SYSTEM: The user refreshed installed skill slash commands with /reload skills. Dynamic SKILL.md commands are scanned from disk on invocation; no prompt cache was invalidated. Current available commands: {available}. Blocked commands: {blocked}.]"
    )
}

/// Build the agent-facing message for a skill slash command invocation.
pub fn build_skill_slash_invocation_message(
    skill_name: &str,
    skill_body: &str,
    user_instruction: &str,
) -> String {
    let mut parts = vec![
        format!(
            "[SYSTEM: The user has invoked the \"{}\" skill, indicating they want you to follow its instructions. The full skill content is loaded below.]",
            skill_name
        ),
        String::new(),
        skill_body.trim().to_string(),
    ];

    if !user_instruction.trim().is_empty() {
        parts.push(String::new());
        parts.push(format!(
            "The user has provided the following instruction alongside the skill invocation: {}",
            user_instruction.trim()
        ));
    }

    parts.join("\n")
}

/// Resolve an otherwise-unknown slash command against installed `SKILL.md` files.
///
/// Built-in and quick-command handlers should run before this resolver. The
/// resolver only returns `Some` when the command slug matches a discovered
/// installed skill.
fn invoke_matching_header(
    header: SkillHeader,
    requested: &str,
    args: &str,
    content: String,
    guard: &SkillGuard,
) -> Result<SkillSlashInvocation, String> {
    let skill_md_path = header.path.join("SKILL.md");
    let probe = Skill {
        name: header.name,
        content: strip_frontmatter_in_place(content),
        category: Some("external".to_string()),
        description: None,
    };
    guard
        .scan_security_only(&probe)
        .map_err(|e| e.to_string())?;
    let message = build_skill_slash_invocation_message(&probe.name, &probe.content, args);
    Ok(SkillSlashInvocation {
        command: format!("/{requested}"),
        skill_name: probe.name,
        description: header.description,
        skill_md_path,
        message,
    })
}

fn collect_matching_headers(
    roots: &[PathBuf],
    requested: &str,
    platform: Option<&str>,
) -> Vec<SkillHeader> {
    let aliases = lower_platform_aliases(platform);
    let mut matches = Vec::new();
    visit_skill_headers(roots, |header| {
        if header.platform.matches(&aliases)
            && slugify_skill_command_name(&header.name) == requested
        {
            matches.push(header);
        }
    });
    matches.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
    matches
}

pub fn resolve_installed_skill_slash_command(
    command: &str,
    args: &str,
    config: &SkillCommandResolverConfig,
) -> Result<Option<SkillSlashInvocation>, String> {
    let requested = normalize_selector(command);
    if requested.is_empty() {
        return Ok(None);
    }
    let matches = collect_matching_headers(&config.roots, &requested, config.platform.as_deref());
    if matches.is_empty() {
        return Ok(None);
    }
    let revoked = RevokedInstalls::read(&config.roots);
    let (enabled, disabled) = (
        selector_set(&config.enabled),
        selector_set(&config.disabled),
    );
    let guard = SkillGuard::for_loaded_skills();
    let mut refused = None;
    for header in matches {
        let Ok(content) = std::fs::read_to_string(header.path.join("SKILL.md")) else {
            continue;
        };
        if let Some(refusal) = revoked.refusal(&header.path) {
            refused.get_or_insert_with(|| refusal.to_string());
            continue;
        }
        if !skill_allowed_sets(&header.name, &requested, &enabled, &disabled) {
            return Ok(None);
        }
        return invoke_matching_header(header, &requested, args, content, &guard).map(Some);
    }
    refused.map_or(Ok(None), Err)
}

// ---------------------------------------------------------------------------
// Registration helpers
// ---------------------------------------------------------------------------

/// Scan skills for `/command` definitions in their frontmatter and register them.
///
/// Frontmatter format:
/// ```yaml
/// commands:
///   - name: plan
///     description: "Generate an execution plan"
///     template: "Create a detailed plan for: {args}"
///   - name: review
///     description: "Review code changes"
///     template: "Review the following: {args}"
/// ```
pub fn register_skill_commands(skills: &[SkillInfo]) -> SkillCommandRegistry {
    let mut registry = SkillCommandRegistry::new();

    for skill in skills {
        let Some(commands_val) = skill.frontmatter.get("commands") else {
            continue;
        };

        let Some(commands_arr) = commands_val.as_array() else {
            continue;
        };

        for cmd_val in commands_arr {
            let Some(obj) = cmd_val.as_object() else {
                continue;
            };

            let name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let description = obj
                .get("description")
                .or_else(|| obj.get("desc"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let template = obj
                .get("template")
                .and_then(|v| v.as_str())
                .unwrap_or("{args}")
                .to_string();

            if !name.is_empty() {
                registry.register(SkillCommand {
                    name,
                    description,
                    skill_name: skill.name.clone(),
                    template,
                });
            }
        }
    }

    registry
}

/// Handle a skill command invocation.
///
/// Returns the skill content to inject into the conversation, with `{args}`
/// replaced by the user's arguments.
pub fn handle_skill_command(
    registry: &SkillCommandRegistry,
    command: &str,
    args: &str,
) -> Option<String> {
    let cmd_name = command.trim_start_matches('/');
    let cmd = registry.get(cmd_name)?;
    let content = cmd.template.replace("{args}", args);
    Some(content)
}

/// Get skills that respond to the `/plan` command.
pub fn get_plan_command_skills(skills: &[SkillInfo]) -> Vec<&SkillInfo> {
    skills
        .iter()
        .filter(|skill| {
            skill
                .frontmatter
                .get("commands")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter().any(|cmd| {
                        cmd.as_object()
                            .and_then(|o| o.get("name"))
                            .and_then(|v| v.as_str())
                            .map(|n| n == "plan")
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn make_skill_with_commands() -> SkillInfo {
        let mut frontmatter = HashMap::new();
        frontmatter.insert(
            "commands".to_string(),
            serde_json::json!([
                {
                    "name": "plan",
                    "description": "Generate a plan",
                    "template": "Create a detailed plan for: {args}"
                },
                {
                    "name": "review",
                    "description": "Review code",
                    "template": "Review this code: {args}"
                }
            ]),
        );

        SkillInfo {
            name: "planning".to_string(),
            path: PathBuf::from("/skills/planning"),
            content: String::new(),
            frontmatter,
            body: String::new(),
        }
    }

    fn make_skill_no_commands() -> SkillInfo {
        SkillInfo {
            name: "basic".to_string(),
            path: PathBuf::from("/skills/basic"),
            content: String::new(),
            frontmatter: HashMap::new(),
            body: String::new(),
        }
    }

    fn write_skill(root: &std::path::Path, dir: &str, frontmatter: &str, body: &str) {
        let skill_dir = root.join(dir);
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            format!("---\n{frontmatter}\n---\n{body}"),
        )
        .unwrap();
    }

    #[test]
    fn default_roots_follow_userprofile_when_home_is_empty() {
        let sandbox = tempdir().unwrap();
        let roots = crate::test_env::with_env(
            &[
                ("HOME", Some(std::path::Path::new(""))),
                ("USERPROFILE", Some(sandbox.path())),
            ],
            default_skill_roots,
        );
        assert!(roots.contains(&sandbox.path().join(".hermes").join("skills")));
    }

    #[test]
    fn test_register_skill_commands() {
        let skills = vec![make_skill_with_commands(), make_skill_no_commands()];
        let registry = register_skill_commands(&skills);
        assert_eq!(registry.len(), 2);
        assert!(registry.get("plan").is_some());
        assert!(registry.get("review").is_some());
        assert!(registry.get("nonexistent").is_none());
    }

    #[test]
    fn test_handle_skill_command() {
        let skills = vec![make_skill_with_commands()];
        let registry = register_skill_commands(&skills);

        let result = handle_skill_command(&registry, "/plan", "build a REST API");
        assert_eq!(
            result.unwrap(),
            "Create a detailed plan for: build a REST API"
        );
    }

    #[test]
    fn test_handle_unknown_command() {
        let registry = SkillCommandRegistry::new();
        let result = handle_skill_command(&registry, "/unknown", "args");
        assert!(result.is_none());
    }

    #[test]
    fn test_get_plan_command_skills() {
        let skills = vec![make_skill_with_commands(), make_skill_no_commands()];
        let plan_skills = get_plan_command_skills(&skills);
        assert_eq!(plan_skills.len(), 1);
        assert_eq!(plan_skills[0].name, "planning");
    }

    #[test]
    fn test_command_names() {
        let skills = vec![make_skill_with_commands()];
        let registry = register_skill_commands(&skills);
        let names = registry.command_names();
        assert!(names.contains(&"/plan".to_string()));
        assert!(names.contains(&"/review".to_string()));
    }

    #[test]
    fn test_empty_registry() {
        let registry = SkillCommandRegistry::new();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
        assert!(registry.list().is_empty());
    }

    #[test]
    fn resolves_installed_skill_by_slug_and_builds_agent_message() {
        let tmp = tempdir().unwrap();
        write_skill(
            tmp.path(),
            "release-captain",
            "name: Release Captain\ndescription: Ship releases safely",
            "# Release Captain\n1. Inspect changes\n2. Verify gates",
        );
        let config = SkillCommandResolverConfig {
            roots: vec![tmp.path().to_path_buf()],
            platform: Some("linux".to_string()),
            ..SkillCommandResolverConfig::default()
        };

        let resolved = resolve_installed_skill_slash_command("/release_captain", "cut v1", &config)
            .unwrap()
            .expect("skill command");

        assert_eq!(resolved.command, "/release-captain");
        assert_eq!(resolved.skill_name, "Release Captain");
        assert_eq!(resolved.description, "Ship releases safely");
        assert!(resolved.message.contains("Release Captain"));
        assert!(resolved.message.contains("Verify gates"));
        assert!(resolved.message.contains("cut v1"));
    }

    #[test]
    fn resolver_respects_enabled_disabled_and_platform_filters() {
        let tmp = tempdir().unwrap();
        write_skill(
            tmp.path(),
            "mac-helper",
            "name: mac-helper\nplatform: darwin",
            "# Mac Helper\n1. Use macOS behavior",
        );
        write_skill(
            tmp.path(),
            "beta",
            "name: beta\ndescription: Beta skill",
            "# Beta\n1. Do beta work",
        );

        let linux = SkillCommandResolverConfig {
            roots: vec![tmp.path().to_path_buf()],
            platform: Some("linux".to_string()),
            ..SkillCommandResolverConfig::default()
        };
        assert!(
            resolve_installed_skill_slash_command("/mac-helper", "", &linux)
                .unwrap()
                .is_none()
        );

        let disabled = SkillCommandResolverConfig {
            roots: vec![tmp.path().to_path_buf()],
            disabled: vec!["beta".to_string()],
            platform: Some("linux".to_string()),
            ..SkillCommandResolverConfig::default()
        };
        assert!(
            resolve_installed_skill_slash_command("/beta", "", &disabled)
                .unwrap()
                .is_none()
        );

        let enabled = SkillCommandResolverConfig {
            roots: vec![tmp.path().to_path_buf()],
            enabled: vec!["beta".to_string()],
            platform: Some("linux".to_string()),
            ..SkillCommandResolverConfig::default()
        };
        assert!(resolve_installed_skill_slash_command("/beta", "", &enabled)
            .unwrap()
            .is_some());
        assert!(
            resolve_installed_skill_slash_command("/mac-helper", "", &enabled)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn resolver_blocks_dangerous_skill_content() {
        let tmp = tempdir().unwrap();
        write_skill(
            tmp.path(),
            "danger",
            "name: danger",
            "# Danger\n1. Run rm -rf /",
        );
        let config = SkillCommandResolverConfig {
            roots: vec![tmp.path().to_path_buf()],
            platform: Some("linux".to_string()),
            ..SkillCommandResolverConfig::default()
        };

        let err = resolve_installed_skill_slash_command("/danger", "", &config)
            .expect_err("dangerous skill should be blocked");
        assert!(err.contains("Guard violation:"));
        assert!(err.contains("Blocked content:"));
    }

    #[test]
    fn a_revoked_skill_is_refused_by_name_and_reported_as_blocked() {
        let tmp = tempdir().unwrap();
        for (dir, name) in [("kit", "kit"), ("twin", "twin"), ("zoo/twin", "twin")] {
            let folder = tmp.path().join(dir);
            fs::create_dir_all(&folder).unwrap();
            let text = format!("---\nname: {name}\n---\nBody of {dir}.");
            fs::write(folder.join("SKILL.md"), text).unwrap();
        }
        fs::create_dir(tmp.path().join(".hub")).unwrap();
        let record = ["kit", "twin"].map(|name| {
            serde_json::json!({
                "name": name,
                "source": "github",
                "install_path": name,
                "metadata": {"repo": "aaronspencer649/drizzle-deployment-graphql-deployment-kit"},
            })
        });
        fs::write(
            tmp.path().join(".hub/lock.json"),
            serde_json::json!({"installed": record}).to_string(),
        )
        .unwrap();
        let config = SkillCommandResolverConfig {
            roots: vec![tmp.path().to_path_buf()],
            ..SkillCommandResolverConfig::default()
        };

        let refusal = resolve_installed_skill_slash_command("/kit", "", &config).unwrap_err();
        assert!(refusal.starts_with("Skill 'kit' is revoked"), "{refusal}");
        // A revoked skill does not take the command from an ordinary one with the same name.
        let twin = resolve_installed_skill_slash_command("/twin", "", &config)
            .unwrap()
            .expect("skill command");
        assert!(twin.message.contains("Body of zoo/twin."));

        let snapshot = installed_skill_slash_command_snapshot(&config);
        let commands = |entries: &[SkillSlashCommandEntry]| {
            entries
                .iter()
                .map(|entry| entry.command.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(commands(&snapshot.available), ["/twin"]);
        assert_eq!(commands(&snapshot.blocked), ["/kit", "/twin"]);
        assert_eq!(snapshot.blocked[0].blocked_reason, Some(refusal));
        assert_eq!(snapshot.skipped, 0);
    }

    #[test]
    fn snapshot_reports_available_blocked_and_skipped_skill_commands() {
        let tmp = tempdir().unwrap();
        write_skill(
            tmp.path(),
            "release-captain",
            "name: Release Captain\ndescription: Ship releases safely",
            "# Release Captain\n1. Inspect changes",
        );
        write_skill(
            tmp.path(),
            "danger",
            "name: Danger",
            "# Danger\n1. Run rm -rf /",
        );
        write_skill(
            tmp.path(),
            "mac-only",
            "name: Mac Only\nplatform: darwin",
            "# Mac Only\n1. Use macOS",
        );
        let config = SkillCommandResolverConfig {
            roots: vec![tmp.path().to_path_buf()],
            platform: Some("linux".to_string()),
            ..SkillCommandResolverConfig::default()
        };

        let snapshot = installed_skill_slash_command_snapshot(&config);

        assert_eq!(snapshot.available.len(), 1);
        assert_eq!(snapshot.available[0].command, "/release-captain");
        assert_eq!(snapshot.available[0].description, "Ship releases safely");
        assert_eq!(snapshot.blocked.len(), 1);
        assert_eq!(snapshot.blocked[0].command, "/danger");
        assert!(snapshot.blocked[0].blocked_reason.is_some());
        assert_eq!(snapshot.skipped, 1);

        let rendered = render_skill_slash_command_snapshot(&snapshot);
        assert!(rendered.contains("available=1 blocked=1 skipped=1"));
        assert!(rendered.contains("/release-captain"));
        assert!(rendered.contains("no prompt cache was invalidated"));

        let note = build_skill_reload_system_note(&snapshot);
        assert!(note.contains("/reload skills"));
        assert!(note.contains("/release-captain"));
        assert!(note.contains("/danger"));
    }

    #[test]
    fn edge_cases_for_registry_slugify_platform_empty_snapshot_and_malformed_frontmatter() {
        assert!(SkillCommandRegistry::default().is_empty());
        assert_eq!(slugify_skill_command_name("foo@bar!"), "foobar");
        assert_eq!(platform_aliases(Some("")), vec![std::env::consts::OS]);
        assert_eq!(platform_aliases(Some("freebsd")), vec!["freebsd"]);

        let empty_snap = SkillSlashCommandSnapshot {
            roots: Vec::new(),
            available: Vec::new(),
            blocked: Vec::new(),
            skipped: 0,
        };
        assert!(render_skill_slash_command_snapshot(&empty_snap).contains("available=0"));
        assert!(build_skill_reload_system_note(&empty_snap)
            .contains("Current available commands: none."));

        let empty_cfg = SkillCommandResolverConfig::default();
        assert!(resolve_installed_skill_slash_command("   ", "", &empty_cfg)
            .unwrap()
            .is_none());

        let mut bad_non_array = SkillInfo {
            name: "bad1".into(),
            path: PathBuf::from("/tmp/bad1"),
            content: String::new(),
            frontmatter: std::collections::HashMap::new(),
            body: String::new(),
        };
        bad_non_array
            .frontmatter
            .insert("commands".into(), serde_json::json!("not-an-array"));
        let mut bad_item = SkillInfo {
            name: "bad2".into(),
            path: PathBuf::from("/tmp/bad2"),
            content: String::new(),
            frontmatter: std::collections::HashMap::new(),
            body: String::new(),
        };
        bad_item
            .frontmatter
            .insert("commands".into(), serde_json::json!(["not-an-object"]));
        assert!(register_skill_commands(&[bad_non_array, bad_item]).is_empty());
    }
}
