// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Terminal tools: terminal command execution and process management

use async_trait::async_trait;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use hermes_core::{
    tool_schema, CommandOutput, JsonSchema, TerminalBackend, ToolError, ToolHandler, ToolSchema,
};

use crate::ansi_strip::strip_ansi;
use crate::gateway_approval::GatewayApprovalBinding;
use crate::tools::command_gate::{CommandGate, GatedText};

const DEFAULT_FOREGROUND_MAX_TIMEOUT_SECS: u64 = 600;

fn foreground_max_timeout_secs() -> u64 {
    std::env::var("TERMINAL_MAX_FOREGROUND_TIMEOUT")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_FOREGROUND_MAX_TIMEOUT_SECS)
}

fn non_local_terminal_cwd_from_env() -> Option<String> {
    std::env::var("TERMINAL_ENV")
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty() && value != "local")?;
    std::env::var("TERMINAL_CWD")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| {
            !value.is_empty()
                && value != "."
                && !value.eq_ignore_ascii_case("auto")
                && !value.eq_ignore_ascii_case("cwd")
        })
}

fn has_unquoted_trailing_background_operator(command: &str) -> bool {
    let Some(before) = command.trim_end().strip_suffix('&') else {
        return false;
    };
    let slash_count = before.chars().rev().take_while(|&ch| ch == '\\').count();
    slash_count.is_multiple_of(2)
}

pub(crate) fn strip_unquoted_continuations(command: &str) -> String {
    let mut out = String::with_capacity(command.len());
    let mut chars = command.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            out.push(ch);
            if q == '"' && ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if matches!(ch, '\'' | '"') {
            quote = Some(ch);
            out.push(ch);
            continue;
        }
        if ch == '\\' && matches!(chars.peek(), Some('\n' | '\r')) {
            if chars.peek() == Some(&'\r') {
                chars.next();
            }
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            continue;
        }
        out.push(ch);
    }
    out
}

pub(crate) fn split_unquoted_commands(command: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut chars = command.char_indices();
    while let Some((i, ch)) = chars.next() {
        if let Some(q) = quote {
            if q == '"' && ch == '\\' {
                let _ = chars.next();
            } else if ch == q {
                quote = None;
            }
        } else if ch == '\\' {
            let _ = chars.next();
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if matches!(ch, '\n' | ';' | '|' | '&') {
            segments.push(&command[start..i]);
            start = i + 1;
        }
    }
    segments.push(&command[start..]);
    segments
}

fn collapsed_lower_words(command: &str) -> String {
    strip_unquoted_continuations(command)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Refuses a foreground command that asks for too long or belongs in the background.
fn check_foreground(command: &str, timeout: Option<u64>) -> Result<(), ToolError> {
    let max_timeout = foreground_max_timeout_secs();
    let too_long = timeout.filter(|timeout| *timeout > max_timeout).map(|timeout| {
        format!("Foreground timeout {timeout}s exceeds max {max_timeout}s. Use background=true with process polling for longer commands.")
    });
    let error = too_long
        .or_else(|| foreground_background_wrapper_error(command))
        .or_else(|| long_lived_foreground_error(command));
    error.map_or(Ok(()), |error| Err(ToolError::ExecutionFailed(error)))
}

pub(crate) fn foreground_background_wrapper_error(command: &str) -> Option<String> {
    let lower = collapsed_lower_words(command);
    let padded = format!(" {lower} ");
    if has_unquoted_trailing_background_operator(command) {
        return Some(
            "Foreground command uses '&' shell backgrounding. Use terminal(background=true) so Hermes can track lifecycle and output.".to_string(),
        );
    }
    if lower.starts_with("nohup ") || padded.contains(" nohup ") {
        return Some(
            "Foreground command uses nohup. Use terminal(background=true) instead of shell-level background wrappers.".to_string(),
        );
    }
    if lower.starts_with("setsid ") || padded.contains(" setsid ") || padded.contains(" disown ") {
        return Some(
            "Foreground command uses setsid/disown. Use terminal(background=true) so Hermes can manage the process.".to_string(),
        );
    }
    None
}

fn is_help_variant(command: &str) -> bool {
    command
        .split_ascii_whitespace()
        .any(|part| matches!(part, "--help" | "-h" | "help"))
}

pub(crate) fn long_lived_foreground_error(command: &str) -> Option<String> {
    const LONG_LIVED: &[&str] = &[
        " pnpm dev ",
        " npm run dev ",
        " yarn dev ",
        " bun dev ",
        " next dev ",
        " vite ",
        " webpack serve ",
        " cargo watch ",
        " python -m http.server ",
        " python3 -m http.server ",
        " uvicorn ",
        " gunicorn ",
    ];
    let unwrapped = strip_unquoted_continuations(command);
    let has_long_lived = split_unquoted_commands(&unwrapped)
        .into_iter()
        .any(|segment| {
            if is_help_variant(segment) {
                return false;
            }
            let padded = format!(" {} ", collapsed_lower_words(segment));
            LONG_LIVED.iter().any(|needle| padded.contains(needle))
        });

    has_long_lived.then(|| {
        "This foreground command appears to start a long-lived server/watch process. Run it with background=true, then verify readiness with logs or a health check.".to_string()
    })
}

fn terminal_verification_recording_enabled() -> bool {
    !cfg!(test)
        || std::env::var("HERMES_RECORD_VERIFICATION_EVIDENCE_IN_TESTS")
            .ok()
            .is_some_and(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
}

// ---------------------------------------------------------------------------
// TerminalHandler
// ---------------------------------------------------------------------------

/// Tool for executing terminal commands via an injected backend.
pub struct TerminalHandler {
    backend: Arc<dyn TerminalBackend>,
    gate: CommandGate,
    session_workdir: Option<String>,
    task_cwds: Arc<Mutex<HashMap<String, String>>>,
}

impl TerminalHandler {
    pub fn new(backend: Arc<dyn TerminalBackend>) -> Self {
        Self {
            backend,
            gate: CommandGate::default(),
            session_workdir: None,
            task_cwds: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// For one gateway turn: a command that needs confirmation runs only on
    /// that user's approval, as [`crate::gateway_approval`] describes.
    pub fn with_gateway_approval(mut self, binding: GatewayApprovalBinding) -> Self {
        self.gate.gateway = Some(binding);
        self
    }

    /// Bind an explicit centralised execution authority (V1-1B) to command approval.
    pub fn with_authority(mut self, authority: hermes_core::authority::ExecutionAuthority) -> Self {
        self.gate.approval = self.gate.approval.with_authority(authority);
        self
    }

    /// Attach a fail-closed authority decision sink (V1-1B / C2C-3) to command approval.
    pub fn with_decision_sink(mut self, sink: hermes_core::authority::SharedDecisionSink) -> Self {
        self.gate.approval = self.gate.approval.with_decision_sink(sink);
        self
    }

    /// Use the caller's working directory when the tool call omits `workdir`.
    pub fn with_session_workdir(mut self, workdir: String) -> Self {
        self.session_workdir = Some(workdir);
        self
    }

    pub fn set_task_cwd(&self, task_id: impl Into<String>, cwd: impl Into<String>) {
        let task_id = task_id.into();
        let cwd = cwd.into();
        if task_id.trim().is_empty() || cwd.trim().is_empty() {
            return;
        }
        self.task_cwds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(task_id, cwd);
    }

    pub fn clear_task_cwd(&self, task_id: &str) {
        self.task_cwds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(task_id);
    }

    fn task_cwd(&self, task_id: &str) -> Option<String> {
        if task_id.trim().is_empty() {
            return None;
        }
        self.task_cwds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(task_id)
            .cloned()
    }

    /// The folder a command runs in: the one the desktop showed, else the one asked for, then
    /// the session's, the task's and the environment's.
    fn workdir(&self, params: &Value, approved_folder: Option<&str>) -> Option<String> {
        let text = |key: &str| params.get(key).and_then(Value::as_str);
        approved_folder
            .or_else(|| text("workdir"))
            .map(str::to_owned)
            .or_else(|| self.session_workdir.clone())
            .or_else(|| self.task_cwd(text("task_id")?))
            .or_else(non_local_terminal_cwd_from_env)
    }

    fn record_foreground_verification(
        command: &str,
        workdir: Option<&str>,
        session_id: Option<&str>,
        clean_out: Option<&str>,
        clean_err: Option<&str>,
        exit_code: i32,
    ) {
        let raw_rendered = format_clean_command_output(clean_out, clean_err, exit_code);
        let session_id = session_id
            .map(str::to_string)
            .or_else(|| std::env::var("HERMES_SESSION_KEY").ok());
        let _ = crate::verification_evidence::record_terminal_result(
            command,
            workdir.map(Path::new),
            session_id.as_deref(),
            exit_code,
            &raw_rendered,
        );
    }

    fn finalize_command_output(
        command: &str,
        workdir: Option<&str>,
        session_id: Option<&str>,
        background: bool,
        output: &CommandOutput,
    ) -> String {
        let (clean_out, clean_err) = clean_command_streams(output);
        if !background && terminal_verification_recording_enabled() {
            Self::record_foreground_verification(
                command,
                workdir,
                session_id,
                clean_out.as_deref(),
                clean_err.as_deref(),
                output.exit_code,
            );
        }
        format_clean_command_output_for_command(
            command,
            clean_out.as_deref(),
            clean_err.as_deref(),
            output.exit_code,
        )
    }

    pub(crate) async fn execute_in(
        &self,
        params: Value,
        approved_folder: Option<&str>,
    ) -> Result<String, ToolError> {
        let text = |key: &str| params.get(key).and_then(Value::as_str);
        let command = text("command")
            .ok_or_else(|| ToolError::InvalidParams("Missing 'command' parameter".into()))?;

        let timeout = params.get("timeout").and_then(|v| v.as_u64());
        let flag = |key: &str| params.get(key).and_then(Value::as_bool) == Some(true);
        let background = flag("background");
        if !background {
            check_foreground(command, timeout)?;
        }

        self.gate
            .authorise(&GatedText::terminal(command, &params)?)
            .await?;

        // The grant matches the exact submitted parameters. Only after that
        // check can we use the directory the desktop showed, never the alias.
        let workdir = self.workdir(&params, approved_folder);

        self.backend
            .execute_command_with_stdin(
                &transform_sudo_command(command),
                timeout,
                workdir.as_deref(),
                background,
                flag("pty"),
                text("stdin_data"),
            )
            .await
            .map(|output| {
                Self::finalize_command_output(
                    command,
                    workdir.as_deref(),
                    text("session_id"),
                    background,
                    &output,
                )
            })
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }
}

#[async_trait]
impl ToolHandler for TerminalHandler {
    async fn execute(&self, params: Value) -> Result<String, ToolError> {
        self.execute_in(params, None).await
    }

    fn schema(&self) -> ToolSchema {
        let mut props = IndexMap::new();
        props.insert(
            "command".into(),
            json!({
                "type": "string",
                "description": "The command to execute. The configured terminal already runs it in a shell; do not wrap commands in `bash -lc`, `sh -c`, or `zsh -c` because shell-string wrappers require explicit approval. For multi-step read-only probes, prefer separate terminal calls or direct `cmd1; cmd2` commands."
            }),
        );
        props.insert(
            "timeout".into(),
            json!({
                "type": "integer",
                "description": format!(
                    "Timeout in seconds. Foreground commands above {}s are rejected; use background=true for longer jobs.",
                    foreground_max_timeout_secs()
                )
            }),
        );
        props.insert(
            "workdir".into(),
            json!({
                "type": "string",
                "description": "Working directory for the command. Overrides registered task cwd."
            }),
        );
        props.insert(
            "task_id".into(),
            json!({
                "type": "string",
                "description": "Optional task/session id used to resolve a registered cwd when workdir is omitted"
            }),
        );
        props.insert(
            "background".into(),
            json!({
                "type": "boolean",
                "description": "Run command in background (default: false)",
                "default": false
            }),
        );
        props.insert(
            "pty".into(),
            json!({
                "type": "boolean",
                "description": "Run command in PTY mode for interactive programs (default: false)",
                "default": false
            }),
        );
        props.insert(
            "stdin_data".into(),
            json!({
                "type": "string",
                "description": "Optional data piped to command stdin. Use this for large payloads instead of embedding content directly in the command. Input that a shell or an interpreter would run is approval-checked like a command."
            }),
        );

        tool_schema(
            "terminal",
            "Execute a terminal command. Returns stdout, stderr, and exit code. Use direct commands; shell-string wrappers such as `bash -lc` are approval-gated.",
            JsonSchema::object(props, vec!["command".into()]),
        )
    }
}

fn clean_command_streams(output: &CommandOutput) -> (Option<Cow<'_, str>>, Option<Cow<'_, str>>) {
    let clean_out = (!output.stdout.is_empty()).then(|| strip_and_redact_cow(&output.stdout));
    let clean_err = (!output.stderr.is_empty()).then(|| strip_and_redact_cow(&output.stderr));
    (clean_out, clean_err)
}

fn format_clean_command_output_for_command(
    command: &str,
    clean_out: Option<&str>,
    clean_err: Option<&str>,
    exit_code: i32,
) -> String {
    use crate::tools::terminal_normalizer::{
        is_already_compressed_command, normalize_terminal_stream_with_budget as normalize,
        shared_stream_budgets,
    };
    let compressed = is_already_compressed_command(command);
    let out_lines = clean_out.map_or(0, |s| s.lines().count());
    let err_lines = clean_err.map_or(0, |s| s.lines().count());
    let ((out_head, out_tail), (err_head, err_tail)) = shared_stream_budgets(out_lines, err_lines);
    let mut result = String::new();
    if let Some(clean) = clean_out {
        result.push_str(&normalize(clean, exit_code, compressed, out_head, out_tail));
    }
    if let Some(clean) = clean_err {
        if !result.is_empty() {
            result.push_str("\n--- STDERR ---\n");
        }
        result.push_str(&normalize(clean, exit_code, compressed, err_head, err_tail));
    }
    if exit_code != 0 {
        result.push_str(&format!("\n[exit code: {}]", exit_code));
    } else if result.is_empty() {
        result = format!("[exit code: {}]", exit_code);
    }
    result
}

/// Format command output for display with B4.1 presentation normalization.
/// Preserves ANSI stripping, secret redaction, stdout/stderr provenance, and exit code,
/// while skipping normalization when `command` already invokes `rtk`.
#[cfg(test)]
pub(crate) fn format_command_output_for_command(command: &str, output: &CommandOutput) -> String {
    let (clean_out, clean_err) = clean_command_streams(output);
    format_clean_command_output_for_command(
        command,
        clean_out.as_deref(),
        clean_err.as_deref(),
        output.exit_code,
    )
}

/// Format pre-cleaned command streams (raw redacted form, used for verification evidence).
fn format_clean_command_output<'a>(
    clean_out: Option<&'a str>,
    clean_err: Option<&'a str>,
    exit_code: i32,
) -> Cow<'a, str> {
    if let (0, Some(out), None) = (exit_code, clean_out.filter(|s| !s.is_empty()), clean_err) {
        return Cow::Borrowed(out);
    }
    let mut result = String::new();
    if let Some(clean) = clean_out {
        result.push_str(clean);
    }
    if let Some(clean) = clean_err {
        if !result.is_empty() {
            result.push_str("\n--- STDERR ---\n");
        }
        result.push_str(clean);
    }
    if exit_code != 0 {
        result.push_str(&format!("\n[exit code: {}]", exit_code));
    } else if result.is_empty() {
        result = format!("[exit code: {}]", exit_code);
    }
    Cow::Owned(result)
}

/// Format command output for display (raw redacted form, used for verification evidence).
#[cfg(test)]
fn format_command_output(output: &CommandOutput) -> String {
    let (clean_out, clean_err) = clean_command_streams(output);
    format_clean_command_output(clean_out.as_deref(), clean_err.as_deref(), output.exit_code)
        .into_owned()
}

fn secret_assignment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?P<key>[A-Z0-9_]*(?:SECRET|TOKEN|API[_-]?KEY|PASSWORD|PASSWD|PWD|ACCESS[_-]?KEY)[A-Z0-9_]*)\s*=\s*(?P<value>[^\s]+)",
        )
        .expect("valid terminal secret assignment regex")
    })
}

fn redacted_secret_assignment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|API[_-]?KEY|PASSWORD|PASSWD|PWD|ACCESS[_-]?KEY)[A-Z0-9_]*\s*=\s*<redacted>",
        )
        .expect("valid terminal redacted assignment regex")
    })
}

fn terminal_output_contains_unredacted_secret(text: &str) -> bool {
    let scrubbed = redacted_secret_assignment_regex().replace_all(text, "");
    crate::credential_guard::detect_secrets(&scrubbed).is_some()
}

fn redact_terminal_output_cow(text: &str) -> Cow<'_, str> {
    let assigned = secret_assignment_regex().replace_all(text, "$key=<redacted>");
    if !terminal_output_contains_unredacted_secret(&assigned) {
        return assigned;
    }

    let mut out = String::with_capacity(assigned.len());
    for line in assigned.split_inclusive('\n') {
        let (body, newline) = line
            .strip_suffix('\n')
            .map_or((line, ""), |body| (body, "\n"));
        if terminal_output_contains_unredacted_secret(body) {
            out.push_str("[redacted secret output]");
            out.push_str(newline);
        } else {
            out.push_str(line);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
pub(crate) fn redact_terminal_output_text(text: &str) -> String {
    redact_terminal_output_cow(text).into_owned()
}

fn strip_and_redact_cow(raw: &str) -> Cow<'_, str> {
    match strip_ansi(raw) {
        Cow::Borrowed(clean) => redact_terminal_output_cow(clean),
        Cow::Owned(stripped) => match redact_terminal_output_cow(&stripped) {
            Cow::Borrowed(_) => Cow::Owned(stripped),
            Cow::Owned(redacted) => Cow::Owned(redacted),
        },
    }
}

/// How much of a process's output a report ends with, in bytes.
const PROCESS_PREVIEW_BYTES: usize = 1_000;
const PROCESS_WAIT_OUTPUT_BYTES: usize = 2_000;

/// Extra visible bytes kept ahead of `window` before ANSI-stripping and redacting,
/// giving room for a safe line separator and typical single-line secrets without retry.
const TAIL_SAFETY_MARGIN_BYTES: usize = 2_048;

fn skip_csi_body(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (0x30..=0x3f).contains(&bytes[i]) {
        i += 1;
    }
    while i < bytes.len() && (0x20..=0x2f).contains(&bytes[i]) {
        i += 1;
    }
    if bytes.get(i).is_some_and(|&b| (0x40..=0x7e).contains(&b)) {
        i + 1
    } else {
        i
    }
}

fn skip_ansi_string_body(bytes: &[u8], mut i: usize, allow_bel: bool) -> usize {
    while i < bytes.len() {
        match bytes[i] {
            0x07 if allow_bel => return i + 1,
            0x1b => {
                return if bytes.get(i + 1) == Some(&b'\\') {
                    i + 2
                } else {
                    i
                };
            }
            0xc2 if bytes.get(i + 1) == Some(&0x9c) => return i + 2,
            _ => i += 1,
        }
    }
    i
}

fn skip_esc_sequence(bytes: &[u8], start: usize) -> usize {
    match bytes.get(start + 1).copied() {
        Some(b'[') => skip_csi_body(bytes, start + 2),
        Some(b']') => skip_ansi_string_body(bytes, start + 2, true),
        Some(b'P' | b'X' | b'^' | b'_') => skip_ansi_string_body(bytes, start + 2, false),
        Some(_) => start + 2,
        None => start + 1,
    }
}

fn skip_c1_sequence(bytes: &[u8], start: usize) -> usize {
    match bytes[start + 1] {
        0x9b => skip_csi_body(bytes, start + 2),
        0x9d => skip_ansi_string_body(bytes, start + 2, true),
        0x90 | 0x98 | 0x9e | 0x9f => skip_ansi_string_body(bytes, start + 2, false),
        _ => start + 2,
    }
}

fn count_visible_line_bytes(line: &[u8]) -> usize {
    if !line.contains(&0x1b) && !line.contains(&0xc2) {
        return line.len();
    }
    let mut visible = 0usize;
    let mut i = 0;
    while i < line.len() {
        if line[i] == 0x1b {
            i = skip_esc_sequence(line, i);
        } else if line[i] == 0xc2 && line.get(i + 1).is_some_and(|&b| (0x80..=0x9f).contains(&b)) {
            i = skip_c1_sequence(line, i);
        } else {
            visible += 1;
            i += 1;
        }
    }
    visible
}

/// Updates whether the suffix starting at `line` is guaranteed free of an
/// unopened OSC/DCS/SOS/PM/APC terminator (`BEL`, `ESC \`, or 8-bit `ST`).
fn update_tail_ansi_safety(line: &[u8], tail_safe: bool) -> bool {
    let mut i = 0;
    while i < line.len() {
        match line[i] {
            0x07 => return false,
            0x1b => return line.get(i + 1) != Some(&b'\\'),
            0xc2 if line.get(i + 1) == Some(&0x9c) => return false,
            _ => i += 1,
        }
    }
    tail_safe
}

/// Walks backward line by line from EOF to find an ANSI-safe `\n` boundary
/// retaining at least `target_visible` visible bytes and at least two non-empty lines.
fn find_tail_cut(raw: &str, target_visible: usize) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    let mut end = bytes.len();
    let mut visible = 0usize;
    let mut non_empty_lines = 0usize;
    let mut tail_safe = true;
    while end > 0 {
        let line_start = bytes[..end]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |nl| nl + 1);
        let line = &bytes[line_start..end];
        let newline_byte = usize::from(end < bytes.len());
        visible = visible
            .saturating_add(count_visible_line_bytes(line))
            .saturating_add(newline_byte);
        tail_safe = update_tail_ansi_safety(line, tail_safe);
        if !line.is_empty() {
            non_empty_lines += 1;
        }
        if line_start == 0 {
            return None;
        }
        if visible >= target_visible && non_empty_lines >= 2 && tail_safe {
            return Some((line_start, visible));
        }
        end = line_start - 1;
    }
    None
}

fn contains_pem_key_marker(text: &str) -> bool {
    const NEEDLE: &[u8] = b"private key";
    text.as_bytes()
        .windows(NEEDLE.len())
        .any(|window| window.eq_ignore_ascii_case(NEEDLE))
}

fn next_non_ws_char(text: &str, from: usize) -> (usize, Option<char>) {
    text[from..]
        .char_indices()
        .find(|(_, ch)| !ch.is_whitespace())
        .map_or((text.len(), None), |(rel, ch)| (from + rel, Some(ch)))
}

/// Returns the first `\n`-terminated boundary inside `stripped` that cannot sit
/// inside a multi-line `KEY \s*=\s* VALUE` secret assignment from either side.
fn find_safe_redaction_boundary(stripped: &str) -> Option<usize> {
    let mut saw_non_ws = false;
    let mut last_non_ws = '\0';
    let mut next_non_ws_pos = 0usize;
    let mut next_non_ws_ch: Option<char> = None;
    for (idx, ch) in stripped.char_indices() {
        if ch != '\n' {
            if !ch.is_whitespace() {
                saw_non_ws = true;
                last_non_ws = ch;
            }
            continue;
        }
        if !saw_non_ws || last_non_ws == '=' {
            continue;
        }
        let next = idx + 1;
        if next_non_ws_pos < next {
            (next_non_ws_pos, next_non_ws_ch) = next_non_ws_char(stripped, next);
        }
        if next_non_ws_ch != Some('=') {
            return Some(next);
        }
    }
    None
}

fn trim_to_tail_window(text: &mut String, window: usize) {
    let start = text.ceil_char_boundary(text.len().saturating_sub(window));
    text.drain(..start);
}

fn into_tail_window(text: Cow<'_, str>, window: usize) -> String {
    match text {
        Cow::Borrowed(s) => {
            let start = s.ceil_char_boundary(s.len().saturating_sub(window));
            s[start..].to_owned()
        }
        Cow::Owned(mut s) => {
            trim_to_tail_window(&mut s, window);
            s
        }
    }
}

fn try_presliced_output_tail(raw: &str, window: usize) -> Option<String> {
    let limit = raw.len() / 2;
    let mut target_visible = window.saturating_add(TAIL_SAFETY_MARGIN_BYTES);
    while target_visible < limit {
        let (cut, visible) = find_tail_cut(raw, target_visible)?;
        let stripped = strip_ansi(&raw[cut..]);
        if contains_pem_key_marker(&stripped) {
            return None;
        }
        if let Some(sep) = find_safe_redaction_boundary(&stripped) {
            let redacted = redact_terminal_output_cow(&stripped[sep..]);
            if redacted.len() >= window {
                return Some(into_tail_window(redacted, window));
            }
        }
        target_visible = visible
            .saturating_add(1)
            .max(target_visible)
            .saturating_mul(2);
    }
    None
}

fn sanitize_output_tail(text: &mut String, window: usize) {
    if window == 0 {
        text.clear();
        return;
    }
    if let Some(tail) = try_presliced_output_tail(text, window) {
        *text = tail;
        return;
    }
    match strip_and_redact_cow(text) {
        Cow::Borrowed(_) => trim_to_tail_window(text, window),
        Cow::Owned(mut clean) => {
            trim_to_tail_window(&mut clean, window);
            *text = clean;
        }
    }
}

fn sanitize_process_report_value(value: &mut Value, window: usize) {
    match value {
        Value::String(text) => {
            if let Cow::Owned(clean) = strip_and_redact_cow(text) {
                *text = clean;
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| sanitize_process_report_value(item, window)),
        Value::Object(fields) => {
            for (key, field) in fields {
                if let ("output" | "output_preview", Value::String(text)) =
                    (key.as_str(), &mut *field)
                {
                    sanitize_output_tail(text, window);
                } else {
                    sanitize_process_report_value(field, window);
                }
            }
        }
        _ => {}
    }
}

/// A background process report as the model sees it: escape sequences stripped and secrets
/// redacted in every string, as in foreground output, then output cut to its last `window` bytes.
/// Redaction comes first, as the rest of a cut secret would not be recognised.
pub(super) fn process_output_for_model(mut report: Value, window: usize) -> String {
    sanitize_process_report_value(&mut report, window);
    report.to_string()
}

fn sudo_word_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsudo\b").expect("valid sudo regex"))
}

fn transform_sudo_command_with_password(command: &str, sudo_password: Option<&str>) -> String {
    let Some(password) = sudo_password.filter(|v| !v.is_empty()) else {
        return command.to_string();
    };
    if !sudo_word_regex().is_match(command) {
        return command.to_string();
    }
    let replacement = format!(
        "echo {} | sudo -S -p ''",
        crate::tools::tool_result_storage::shell_quote(password)
    );
    sudo_word_regex()
        .replace_all(command, replacement.as_str())
        .into_owned()
}

fn transform_sudo_command(command: &str) -> String {
    let sudo_password = std::env::var("SUDO_PASSWORD").ok();
    transform_sudo_command_with_password(command, sudo_password.as_deref())
}

fn coerce_string_param(params: &Value, key: &str) -> Option<String> {
    match params.get(key) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        Some(Value::Null) | None => None,
        Some(other) => Some(other.to_string()),
    }
}

fn process_id_param(params: &Value) -> Result<String, ToolError> {
    coerce_string_param(params, "session_id")
        .or_else(|| coerce_string_param(params, "pid"))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            ToolError::InvalidParams("Missing 'session_id' parameter (or deprecated 'pid')".into())
        })
}

fn process_data_param_with_alias(params: &Value, alias: &str) -> Result<String, ToolError> {
    coerce_string_param(params, "data")
        .or_else(|| coerce_string_param(params, alias))
        .ok_or_else(|| {
            ToolError::InvalidParams(format!("Missing 'data' parameter (or alias '{}')", alias))
        })
}

fn process_data_param(params: &Value) -> Result<String, ToolError> {
    process_data_param_with_alias(params, "input")
}

// ---------------------------------------------------------------------------
// ProcessHandler
// ---------------------------------------------------------------------------

/// Backend trait for process management operations.
#[async_trait]
pub trait ProcessBackend: Send + Sync {
    /// List all background processes.
    async fn list_processes(&self) -> Result<String, ToolError>;
    /// Poll a process for output (non-blocking).
    async fn poll_process(&self, session_id: &str) -> Result<String, ToolError>;
    /// Read process output logs.
    async fn read_process_log(
        &self,
        session_id: &str,
        offset: Option<u64>,
        limit: Option<u64>,
    ) -> Result<String, ToolError>;
    /// Wait for a process to complete and return its full output.
    async fn wait_process(
        &self,
        session_id: &str,
        timeout: Option<u64>,
    ) -> Result<String, ToolError>;
    /// Kill a background process.
    async fn kill_process(&self, session_id: &str) -> Result<String, ToolError>;
    /// Write stdin to a running process.
    async fn write_stdin(&self, session_id: &str, data: &str) -> Result<String, ToolError>;
    /// Submit input to a process and get output.
    async fn submit_process(&self, session_id: &str, input: &str) -> Result<String, ToolError>;
    /// Close stdin of a process.
    async fn close_process(&self, session_id: &str) -> Result<String, ToolError>;
    /// The command a session runs, when the backend can tell.
    async fn session_command(&self, _session_id: &str) -> Result<Option<String>, ToolError> {
        Ok(None)
    }
}

/// Tool for managing background processes.
pub struct ProcessHandler {
    backend: std::sync::Arc<dyn ProcessBackend>,
    gate: CommandGate,
}

impl ProcessHandler {
    pub fn new(backend: std::sync::Arc<dyn ProcessBackend>) -> Self {
        Self {
            backend,
            gate: CommandGate::default(),
        }
    }

    /// For one gateway turn, as [`TerminalHandler::with_gateway_approval`].
    pub fn with_gateway_approval(mut self, binding: GatewayApprovalBinding) -> Self {
        self.gate.gateway = Some(binding);
        self
    }

    /// `Ok` when `input` may be sent: the session reads it as data, or what it would run is
    /// approved.
    async fn authorise_input(
        &self,
        action: &str,
        session_id: &str,
        input: &str,
    ) -> Result<(), ToolError> {
        let command = self.backend.session_command(session_id).await?;
        match GatedText::process_input(command.as_deref(), action, session_id, input)? {
            Some(text) => self.gate.authorise(&text).await,
            None => Ok(()),
        }
    }
}

/// Adapter that forwards process operations through `TerminalBackend`.
pub struct TerminalProcessBackendAdapter {
    backend: std::sync::Arc<dyn TerminalBackend>,
}

impl TerminalProcessBackendAdapter {
    pub fn new(backend: std::sync::Arc<dyn TerminalBackend>) -> Self {
        Self { backend }
    }
}

#[async_trait]
impl ProcessBackend for TerminalProcessBackendAdapter {
    async fn list_processes(&self) -> Result<String, ToolError> {
        self.backend
            .list_processes()
            .await
            .map(|report| process_output_for_model(report, PROCESS_PREVIEW_BYTES))
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn poll_process(&self, session_id: &str) -> Result<String, ToolError> {
        self.backend
            .poll_process(session_id)
            .await
            .map(|report| process_output_for_model(report, PROCESS_PREVIEW_BYTES))
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn read_process_log(
        &self,
        session_id: &str,
        offset: Option<u64>,
        limit: Option<u64>,
    ) -> Result<String, ToolError> {
        self.backend
            .read_process_log(session_id, offset, limit)
            .await
            .map(|report| process_output_for_model(report, usize::MAX))
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn wait_process(
        &self,
        session_id: &str,
        timeout: Option<u64>,
    ) -> Result<String, ToolError> {
        self.backend
            .wait_process(session_id, timeout)
            .await
            .map(|report| process_output_for_model(report, PROCESS_WAIT_OUTPUT_BYTES))
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn kill_process(&self, session_id: &str) -> Result<String, ToolError> {
        self.backend
            .kill_process(session_id)
            .await
            .map(|v| v.to_string())
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn write_stdin(&self, session_id: &str, data: &str) -> Result<String, ToolError> {
        self.backend
            .write_process_stdin(session_id, data)
            .await
            .map(|v| v.to_string())
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn submit_process(&self, session_id: &str, input: &str) -> Result<String, ToolError> {
        self.backend
            .submit_process_stdin(session_id, input)
            .await
            .map(|v| v.to_string())
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn close_process(&self, session_id: &str) -> Result<String, ToolError> {
        self.backend
            .close_process_stdin(session_id)
            .await
            .map(|v| v.to_string())
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))
    }

    async fn session_command(&self, session_id: &str) -> Result<Option<String>, ToolError> {
        let report = self
            .backend
            .poll_process(session_id)
            .await
            .map_err(|e| ToolError::ExecutionFailed(e.to_string()))?;
        Ok(report["command"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string))
    }
}

#[async_trait]
impl ToolHandler for ProcessHandler {
    async fn execute(&self, params: Value) -> Result<String, ToolError> {
        let action = params
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::InvalidParams("Missing 'action' parameter".into()))?;

        match action {
            "list" => self.backend.list_processes().await,
            "poll" => {
                let session_id = process_id_param(&params)?;
                self.backend.poll_process(&session_id).await
            }
            "log" => {
                let session_id = process_id_param(&params)?;
                let offset = params.get("offset").and_then(|v| v.as_u64());
                let limit = params.get("limit").and_then(|v| v.as_u64());
                self.backend
                    .read_process_log(&session_id, offset, limit)
                    .await
            }
            "wait" => {
                let session_id = process_id_param(&params)?;
                let timeout = params.get("timeout").and_then(|v| v.as_u64());
                self.backend.wait_process(&session_id, timeout).await
            }
            "kill" => {
                let session_id = process_id_param(&params)?;
                self.backend.kill_process(&session_id).await
            }
            "write" => {
                let session_id = process_id_param(&params)?;
                let data = process_data_param(&params)?;
                self.authorise_input(action, &session_id, &data).await?;
                self.backend.write_stdin(&session_id, &data).await
            }
            "submit" => {
                let session_id = process_id_param(&params)?;
                let input = process_data_param_with_alias(&params, "input")?;
                self.authorise_input(action, &session_id, &format!("{input}\n"))
                    .await?;
                self.backend.submit_process(&session_id, &input).await
            }
            "close" => {
                let session_id = process_id_param(&params)?;
                self.backend.close_process(&session_id).await
            }
            other => Err(ToolError::InvalidParams(format!(
                "Unknown action: {}",
                other
            ))),
        }
    }

    fn schema(&self) -> ToolSchema {
        let mut props = IndexMap::new();
        props.insert(
            "action".into(),
            json!({
                "type": "string",
                "description": "Action to perform: list, poll, log, wait, kill, write, submit, close",
                "enum": ["list", "poll", "log", "wait", "kill", "write", "submit", "close"]
            }),
        );
        props.insert(
            "session_id".into(),
            json!({
                "type": "string",
                "description": "Process session identifier returned from terminal(background=true)"
            }),
        );
        props.insert(
            "pid".into(),
            json!({
                "type": "string",
                "description": "Deprecated alias for session_id"
            }),
        );
        props.insert(
            "timeout".into(),
            json!({
                "type": "integer",
                "description": "Timeout in seconds for 'wait' action"
            }),
        );
        props.insert(
            "offset".into(),
            json!({
                "type": "integer",
                "description": "Starting line offset for 'log' action"
            }),
        );
        props.insert(
            "limit".into(),
            json!({
                "type": "integer",
                "description": "Maximum lines to return for 'log' action"
            }),
        );
        props.insert(
            "data".into(),
            json!({
                "type": "string",
                "description": "Data to write/submit to process stdin (for 'write' and 'submit'). Input to a shell or an interpreter must be whole commands ending in a newline, which 'submit' adds, and is approval-checked like a terminal command"
            }),
        );
        props.insert(
            "input".into(),
            json!({
                "type": "string",
                "description": "Alias for data when using 'submit'"
            }),
        );

        tool_schema(
            "process",
            "Manage background process sessions: list, poll, read logs, wait, kill, write/submit stdin, or close stdin.",
            JsonSchema::object(props, vec!["action".into()]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::lock_env;
    use hermes_core::AgentError;

    #[test]
    fn process_output_is_redacted_before_it_is_cut() {
        let secret = format!("API_KEY={}", "s".repeat(50));
        let report = json!({
            "output": secret,
            "sessions": [
                {"output_preview": secret, "command": "0123456789"},
                {"output_preview": "ab\u{e9}c"},
            ],
        });
        let shown = |window| {
            let text = process_output_for_model(report.clone(), window);
            serde_json::from_str::<Value>(&text).unwrap()
        };
        assert_eq!(
            shown(2),
            json!({
                "output": "d>",
                "sessions": [
                    {"output_preview": "d>", "command": "0123456789"},
                    {"output_preview": "c"},
                ],
            })
        );
        assert_eq!(shown(usize::MAX)["output"], "API_KEY=<redacted>");
    }

    pub(super) struct EnvGuard {
        key: &'static str,
        old: Option<String>,
    }

    impl EnvGuard {
        pub(super) fn remove(key: &'static str) -> Self {
            let old = std::env::var(key).ok();
            std::env::remove_var(key);
            Self { key, old }
        }

        pub(super) fn set(key: &'static str, value: &str) -> Self {
            let old = std::env::var(key).ok();
            std::env::set_var(key, value);
            Self { key, old }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            if let Some(old) = &self.old {
                std::env::set_var(self.key, old);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    pub(super) fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
            .block_on(future)
    }

    struct MockBackend;
    #[async_trait]
    impl TerminalBackend for MockBackend {
        async fn execute_command(
            &self,
            cmd: &str,
            _timeout: Option<u64>,
            _workdir: Option<&str>,
            _bg: bool,
            _pty: bool,
        ) -> Result<CommandOutput, AgentError> {
            Ok(CommandOutput {
                exit_code: 0,
                stdout: format!("output of: {}", cmd),
                stderr: String::new(),
            })
        }
        async fn execute_command_with_stdin(
            &self,
            cmd: &str,
            _timeout: Option<u64>,
            _workdir: Option<&str>,
            _background: bool,
            _pty: bool,
            stdin_data: Option<&str>,
        ) -> Result<CommandOutput, AgentError> {
            Ok(CommandOutput {
                exit_code: 0,
                stdout: format!("output of: {} / stdin={}", cmd, stdin_data.unwrap_or("")),
                stderr: String::new(),
            })
        }
        async fn read_file(
            &self,
            _path: &str,
            _offset: Option<u64>,
            _limit: Option<u64>,
        ) -> Result<String, AgentError> {
            Ok(String::new())
        }
        async fn write_file(&self, _path: &str, _content: &str) -> Result<(), AgentError> {
            Ok(())
        }
        async fn file_exists(&self, _path: &str) -> Result<bool, AgentError> {
            Ok(true)
        }

        async fn list_processes(&self) -> Result<Value, AgentError> {
            Ok(json!({"status":"ok","count":1}))
        }

        async fn poll_process(&self, session_id: &str) -> Result<Value, AgentError> {
            Ok(json!({"status":"running","session_id":session_id,"preview":"\x1b[31mpoll\x1b[0m"}))
        }

        async fn read_process_log(
            &self,
            session_id: &str,
            offset: Option<u64>,
            limit: Option<u64>,
        ) -> Result<Value, AgentError> {
            Ok(json!({
                "status":"running", "session_id":session_id, "offset":offset, "limit":limit,
                "lines":["\x1b[31mlog\x1b[0m"]
            }))
        }

        async fn wait_process(
            &self,
            session_id: &str,
            timeout: Option<u64>,
        ) -> Result<Value, AgentError> {
            Ok(json!({
                "status":"exited","session_id":session_id,
                "timeout":timeout,"preview":"\x1b[31mwait\x1b[0m"
            }))
        }

        async fn kill_process(&self, session_id: &str) -> Result<Value, AgentError> {
            Ok(json!({"status":"killed","session_id":session_id}))
        }

        async fn write_process_stdin(
            &self,
            session_id: &str,
            data: &str,
        ) -> Result<Value, AgentError> {
            Ok(json!({"status":"ok","session_id":session_id,"data":data}))
        }

        async fn close_process_stdin(&self, session_id: &str) -> Result<Value, AgentError> {
            Ok(json!({"status":"ok","session_id":session_id,"closed":true}))
        }
    }

    struct NonzeroExitBackend;

    #[async_trait]
    impl TerminalBackend for NonzeroExitBackend {
        async fn execute_command(
            &self,
            command: &str,
            timeout: Option<u64>,
            workdir: Option<&str>,
            background: bool,
            pty: bool,
        ) -> Result<CommandOutput, AgentError> {
            self.execute_command_with_stdin(command, timeout, workdir, background, pty, None)
                .await
        }

        async fn execute_command_with_stdin(
            &self,
            cmd: &str,
            _timeout: Option<u64>,
            _workdir: Option<&str>,
            _background: bool,
            _pty: bool,
            _stdin_data: Option<&str>,
        ) -> Result<CommandOutput, AgentError> {
            Ok(CommandOutput {
                exit_code: 7,
                stdout: format!("stdout from {cmd}"),
                stderr: format!("stderr from {cmd}"),
            })
        }

        async fn read_file(
            &self,
            _path: &str,
            _offset: Option<u64>,
            _limit: Option<u64>,
        ) -> Result<String, AgentError> {
            Ok(String::new())
        }

        async fn write_file(&self, _path: &str, _content: &str) -> Result<(), AgentError> {
            Ok(())
        }

        async fn file_exists(&self, _path: &str) -> Result<bool, AgentError> {
            Ok(true)
        }
    }

    #[derive(Default)]
    struct RecordingBackend {
        calls: Arc<Mutex<Vec<Option<String>>>>,
    }

    #[async_trait]
    impl TerminalBackend for RecordingBackend {
        async fn execute_command(
            &self,
            cmd: &str,
            timeout: Option<u64>,
            workdir: Option<&str>,
            background: bool,
            pty: bool,
        ) -> Result<CommandOutput, AgentError> {
            self.execute_command_with_stdin(cmd, timeout, workdir, background, pty, None)
                .await
        }

        async fn execute_command_with_stdin(
            &self,
            _cmd: &str,
            _timeout: Option<u64>,
            workdir: Option<&str>,
            _background: bool,
            _pty: bool,
            _stdin_data: Option<&str>,
        ) -> Result<CommandOutput, AgentError> {
            self.calls
                .lock()
                .expect("recording calls lock")
                .push(workdir.map(ToString::to_string));
            Ok(CommandOutput {
                exit_code: 0,
                stdout: "ok".to_string(),
                stderr: String::new(),
            })
        }

        async fn read_file(
            &self,
            _path: &str,
            _offset: Option<u64>,
            _limit: Option<u64>,
        ) -> Result<String, AgentError> {
            Ok(String::new())
        }

        async fn write_file(&self, _path: &str, _content: &str) -> Result<(), AgentError> {
            Ok(())
        }

        async fn file_exists(&self, _path: &str) -> Result<bool, AgentError> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn test_terminal_handler_schema() {
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));
        let schema = handler.schema();
        assert_eq!(schema.name, "terminal");
        let timeout_desc = schema
            .parameters
            .properties
            .as_ref()
            .expect("properties")
            .get("timeout")
            .and_then(Value::as_object)
            .and_then(|obj| obj.get("description"))
            .and_then(Value::as_str)
            .expect("timeout description");
        assert!(timeout_desc.contains("600s"));
        assert!(timeout_desc.contains("background=true"));
    }

    #[test]
    fn test_terminal_handler_execute() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));
        let result = block_on(handler.execute(json!({"command": "echo hello"}))).unwrap();
        assert!(result.contains("echo hello"));
    }

    #[test]
    fn terminal_handler_records_verification_evidence_when_enabled_in_tests() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname='terminal-evidence'\nversion='0.1.0'\n",
        )
        .unwrap();
        let _home = EnvGuard::set("HERMES_HOME", home.to_str().unwrap());
        let _recording = EnvGuard::set("HERMES_RECORD_VERIFICATION_EVIDENCE_IN_TESTS", "1");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));

        let rendered = block_on(handler.execute(json!({
            "command": "cargo test -p hermes-tools",
            "workdir": repo,
            "session_id": "terminal-sid"
        })))
        .unwrap();

        assert!(rendered.contains("cargo test -p hermes-tools"));
        let status = crate::verification_evidence::verification_status(
            Some("terminal-sid"),
            Some(&tmp.path().join("repo")),
        );
        assert_eq!(status.status, "passed");
        let evidence = status.evidence.expect("recorded evidence");
        assert_eq!(evidence.canonical_command, "cargo test -p hermes-tools");
        assert_eq!(evidence.scope, "full");
        assert!(evidence
            .output_preview
            .contains("output of: cargo test -p hermes-tools"));

        // A command left running in the background has proved nothing yet.
        let background = json!({"command": "cargo test -p hermes-tools", "workdir": repo,
            "session_id": "background-sid", "background": true});
        block_on(handler.execute(background)).unwrap();
        let status =
            crate::verification_evidence::verification_status(Some("background-sid"), Some(&repo));
        assert!(status.evidence.is_none(), "{status:?}");
    }

    #[test]
    fn terminal_handler_surfaces_backend_stdout_as_user_visible_output() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));

        let result = block_on(handler.execute(json!({"command": "stdout-only"}))).unwrap();

        assert_eq!(result, "output of: stdout-only / stdin=");
    }

    #[test]
    fn test_terminal_handler_uses_registered_task_cwd_when_workdir_omitted() {
        let _lock = lock_env();
        let _terminal_env = EnvGuard::set("TERMINAL_ENV", "ssh");
        let _terminal_cwd = EnvGuard::set("TERMINAL_CWD", "/remote/env");
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let backend = Arc::new(RecordingBackend::default());
        let calls = backend.calls.clone();
        let handler = TerminalHandler::new(backend);
        handler.set_task_cwd("acp-session-1", "/workspace/acp");

        block_on(handler.execute(json!({
            "command": "pwd",
            "task_id": "acp-session-1"
        })))
        .unwrap();

        let calls = calls.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(calls.as_slice(), [Some("/workspace/acp".to_string())]);
    }

    #[cfg(unix)]
    #[test]
    fn terminal_reports_the_fallback_for_a_deleted_session_directory() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let backend = hermes_environments::LocalBackend::new_with_shell_init(
            10,
            32_768,
            Vec::new(),
            false,
            Vec::new(),
        );
        let handler = TerminalHandler::new(Arc::new(backend));
        let folder = tempfile::tempdir().unwrap();
        let parent = folder.path().canonicalize().unwrap();
        let deleted = parent.join("workspace").join("session");
        std::fs::create_dir_all(&deleted).unwrap();
        handler.set_task_cwd("session", deleted.to_str().unwrap());
        std::fs::remove_dir(&deleted).unwrap();
        std::fs::remove_dir(deleted.parent().unwrap()).unwrap();

        let params = json!({"command": "pwd", "task_id": "session"});
        let notice = block_on(handler.execute(params.clone()))
            .unwrap_err()
            .to_string();
        assert!(notice.contains(deleted.to_str().unwrap()), "{notice}");
        assert!(notice.contains(&format!("{parent:?}")), "{notice}");
        assert!(notice.contains("Command did not run."), "{notice}");

        let explicit_missing = json!({"command": "pwd", "workdir": deleted});
        assert!(block_on(handler.execute(explicit_missing)).is_err());
        let retry = json!({"command": "pwd", "task_id": "session", "workdir": parent});
        let output = block_on(handler.execute(retry)).unwrap();
        assert_eq!(output.trim(), parent.to_str().unwrap());
        assert!(block_on(handler.execute(params)).is_err());
    }

    #[test]
    fn terminal_handler_uses_non_local_terminal_cwd_without_host_validation() {
        let _lock = lock_env();
        let _terminal_env = EnvGuard::set("TERMINAL_ENV", "ssh");
        let _terminal_cwd = EnvGuard::set("TERMINAL_CWD", "/remote/worktree");
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let backend = Arc::new(RecordingBackend::default());
        let calls = backend.calls.clone();
        let handler = TerminalHandler::new(backend);

        block_on(handler.execute(json!({"command": "pwd"}))).unwrap();

        let calls = calls.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(calls.as_slice(), [Some("/remote/worktree".to_string())]);
    }

    #[test]
    fn terminal_handler_does_not_apply_terminal_cwd_for_local_backend() {
        let _lock = lock_env();
        let _terminal_env = EnvGuard::set("TERMINAL_ENV", "local");
        let _terminal_cwd = EnvGuard::set("TERMINAL_CWD", "/host/worktree");
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let backend = Arc::new(RecordingBackend::default());
        let calls = backend.calls.clone();
        let handler = TerminalHandler::new(backend);

        block_on(handler.execute(json!({"command": "pwd"}))).unwrap();

        let calls = calls.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(calls.as_slice(), [None]);
    }

    #[test]
    fn terminal_handler_task_cwds_are_isolated_by_task_id() {
        let _lock = lock_env();
        let _terminal_env = EnvGuard::set("TERMINAL_ENV", "local");
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let backend = Arc::new(RecordingBackend::default());
        let calls = backend.calls.clone();
        let handler = TerminalHandler::new(backend);
        handler.set_task_cwd("task-a", "/workspace/task-a");
        handler.set_task_cwd("task-b", "/workspace/task-b");

        block_on(handler.execute(json!({"command": "pwd", "task_id": "task-a"}))).unwrap();
        block_on(handler.execute(json!({"command": "pwd", "task_id": "task-b"}))).unwrap();
        block_on(handler.execute(json!({"command": "pwd"}))).unwrap();

        handler.clear_task_cwd("task-a");
        handler.clear_task_cwd("task-a");

        block_on(handler.execute(json!({"command": "pwd", "task_id": "task-a"}))).unwrap();
        block_on(handler.execute(json!({"command": "pwd", "task_id": "task-b"}))).unwrap();

        let calls = calls.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            calls.as_slice(),
            [
                Some("/workspace/task-a".to_string()),
                Some("/workspace/task-b".to_string()),
                None,
                None,
                Some("/workspace/task-b".to_string()),
            ]
        );
    }

    #[test]
    fn test_terminal_handler_explicit_workdir_wins_over_task_cwd() {
        let _lock = lock_env();
        let _terminal_env = EnvGuard::set("TERMINAL_ENV", "ssh");
        let _terminal_cwd = EnvGuard::set("TERMINAL_CWD", "/remote/worktree");
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let backend = Arc::new(RecordingBackend::default());
        let calls = backend.calls.clone();
        let handler = TerminalHandler::new(backend);
        handler.set_task_cwd("acp-session-1", "/workspace/acp");

        block_on(handler.execute(json!({
            "command": "pwd",
            "task_id": "acp-session-1",
            "workdir": "/explicit/workdir"
        })))
        .unwrap();

        let calls = calls.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(calls.as_slice(), [Some("/explicit/workdir".to_string())]);
    }

    #[test]
    fn test_terminal_handler_rejects_foreground_timeout_above_cap() {
        let _lock = lock_env();
        let _max = EnvGuard::remove("TERMINAL_MAX_FOREGROUND_TIMEOUT");
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));

        let err = block_on(handler.execute(json!({"command": "echo hello", "timeout": 9999})))
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("9999s"));
        assert!(msg.contains("600s"));
        assert!(msg.contains("background=true"));
        let at_the_cap = json!({"command": "echo hello", "timeout": 600});
        block_on(handler.execute(at_the_cap)).unwrap();
    }

    #[test]
    fn test_terminal_handler_allows_background_timeout_above_cap() {
        let _lock = lock_env();
        let _max = EnvGuard::remove("TERMINAL_MAX_FOREGROUND_TIMEOUT");
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));

        let result = block_on(handler.execute(json!({
            "command": "python server.py",
            "background": true,
            "timeout": 9999
        })))
        .unwrap();
        assert!(result.contains("python server.py"));
    }

    #[test]
    fn test_terminal_handler_rejects_shell_background_wrappers_in_foreground() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));

        for (command, reason) in [
            ("nohup printf public &", "'&' shell backgrounding"),
            ("printf public & \t", "'&' shell backgrounding"),
            ("nohup printf public", "uses nohup"),
            ("setsid printf public", "uses setsid/disown"),
            ("disown", "uses setsid/disown"),
        ] {
            let err = block_on(handler.execute(json!({"command": command}))).unwrap_err();
            assert!(
                matches!(
                    &err,
                    ToolError::ExecutionFailed(message)
                        if message.contains(reason) && message.contains("background=true")
                ),
                "{command:?}: {err}"
            );
        }
    }

    #[test]
    fn test_terminal_handler_rejects_long_lived_server_foreground() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));

        let err = block_on(handler.execute(json!({"command": "pnpm dev"}))).unwrap_err();
        let msg = err.to_string();
        assert!(msg.to_ascii_lowercase().contains("long-lived"));
        assert!(msg.contains("background=true"));
    }

    #[test]
    fn test_terminal_handler_allows_help_variant_for_server_command() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));

        let result = block_on(handler.execute(json!({"command": "pnpm dev --help"}))).unwrap();
        assert!(result.contains("pnpm dev --help"));
    }

    #[test]
    fn test_terminal_handler_execute_with_stdin_data() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));
        let result =
            block_on(handler.execute(json!({"command": "cat", "stdin_data": "abc123"}))).unwrap();
        assert!(result.contains("stdin=abc123"));
    }

    #[test]
    fn test_terminal_handler_denies_confirmation_without_consent() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));
        let err = block_on(handler.execute(json!({"command": "sudo apt update"}))).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Do NOT retry"));
        assert!(msg.contains("rephrase"));
        assert!(msg.contains("same outcome"));
        assert!(msg.contains("Silence is not consent"));
    }

    #[test]
    fn test_terminal_handler_yolo_bypasses_recoverable_confirmation() {
        let _lock = lock_env();
        let _yolo = EnvGuard::set("HERMES_YOLO_MODE", "1");
        let _interactive = EnvGuard::remove("HERMES_INTERACTIVE");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));
        let err = block_on(handler.execute(json!({"command": "rm -rf /tmp/hermes-safe-test"})))
            .unwrap_err();
        assert!(err.to_string().contains("Silence is not consent"));

        let _interactive = EnvGuard::set("HERMES_INTERACTIVE", "1");
        let result =
            block_on(handler.execute(json!({"command": "rm -rf /tmp/hermes-safe-test"}))).unwrap();
        assert!(result.contains("rm -rf /tmp/hermes-safe-test"));
    }

    #[test]
    fn test_terminal_handler_yolo_does_not_bypass_hardline() {
        let _lock = lock_env();
        let _yolo = EnvGuard::set("HERMES_YOLO_MODE", "1");
        let _interactive = EnvGuard::set("HERMES_INTERACTIVE", "1");
        let _session = EnvGuard::remove("HERMES_SESSION_KEY");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));
        let err = block_on(handler.execute(json!({"command": "rm -rf /"}))).unwrap_err();
        assert!(err.to_string().contains("denied by security policy"));
    }

    #[test]
    fn test_terminal_handler_session_yolo_bypasses_recoverable_confirmation() {
        let _lock = lock_env();
        let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
        let _interactive = EnvGuard::set("HERMES_INTERACTIVE", "1");
        let _session = EnvGuard::set("HERMES_SESSION_KEY", "terminal-session-yolo");
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        crate::approval::clear_session("terminal-session-yolo");
        crate::approval::enable_session_yolo("terminal-session-yolo");

        let handler = TerminalHandler::new(std::sync::Arc::new(MockBackend));
        let result =
            block_on(handler.execute(json!({"command": "rm -rf /tmp/hermes-safe-test"}))).unwrap();
        assert!(result.contains("rm -rf /tmp/hermes-safe-test"));

        crate::approval::clear_session("terminal-session-yolo");
    }

    #[tokio::test]
    async fn process_handler_forwards_actions_and_strips_ansi_from_output() {
        let handler = ProcessHandler::new(std::sync::Arc::new(TerminalProcessBackendAdapter::new(
            std::sync::Arc::new(MockBackend),
        )));
        assert_eq!(handler.schema().name, "process");
        for (request, expected) in [
            (json!({"action":"list"}), json!({"status":"ok","count":1})),
            (
                json!({"action":"poll","session_id":"fixture"}),
                json!({"status":"running","session_id":"fixture","preview":"poll"}),
            ),
            (
                json!({"action":"log","session_id":"fixture","offset":10,"limit":50}),
                json!({"status":"running","session_id":"fixture","offset":10,"limit":50,"lines":["log"]}),
            ),
            (
                json!({"action":"wait","pid":"fixture","timeout":3}),
                json!({"status":"exited","session_id":"fixture","timeout":3,"preview":"wait"}),
            ),
            (
                json!({"action":"kill","session_id":"fixture"}),
                json!({"status":"killed","session_id":"fixture"}),
            ),
            (
                json!({"action":"submit","session_id":"fixture","input":"line"}),
                json!({"status":"ok","session_id":"fixture","data":"line\n"}),
            ),
            (
                json!({"action":"close","session_id":"fixture"}),
                json!({"status":"ok","session_id":"fixture","closed":true}),
            ),
        ] {
            let output = handler.execute(request).await.unwrap();
            assert_eq!(serde_json::from_str::<Value>(&output).unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn test_process_handler_coerces_non_string_args() {
        let handler = ProcessHandler::new(std::sync::Arc::new(TerminalProcessBackendAdapter::new(
            std::sync::Arc::new(MockBackend),
        )));
        let write_result = handler
            .execute(json!({"action":"write","session_id":123,"data":456}))
            .await
            .unwrap();
        assert!(write_result.contains("\"session_id\":\"123\""));
        assert!(write_result.contains("\"data\":\"456\""));
    }

    #[tokio::test]
    async fn process_handler_distinguishes_invalid_params_from_backend_errors() {
        let handler = ProcessHandler::new(std::sync::Arc::new(TerminalProcessBackendAdapter::new(
            std::sync::Arc::new(NonzeroExitBackend),
        )));
        for request in [
            json!({}),
            json!({"action":"unknown"}),
            json!({"action":"log"}),
            json!({"action":"write","session_id":"fixture"}),
            json!({"action":"submit","session_id":"fixture"}),
        ] {
            assert!(matches!(
                handler.execute(request).await,
                Err(ToolError::InvalidParams(_))
            ));
        }
        for action in [
            "list", "poll", "log", "wait", "kill", "write", "submit", "close",
        ] {
            let result = handler
                .execute(json!({"action":action,"session_id":"fixture","data":"fixture input"}))
                .await;
            assert!(
                matches!(result, Err(ToolError::ExecutionFailed(message)) if message.contains("not supported")),
                "{action}"
            );
        }
    }

    #[test]
    fn test_transform_sudo_command_quotes_password() {
        let transformed =
            transform_sudo_command_with_password("sudo apt install curl", Some("pa'ss$(whoami)"));
        assert!(transformed.contains("echo 'pa'\\''ss$(whoami)' | sudo -S -p ''"));
        assert!(transformed.ends_with(" apt install curl"));
    }

    #[test]
    fn test_transform_sudo_command_without_password_is_unchanged() {
        let transformed = transform_sudo_command_with_password("sudo apt update", None);
        assert_eq!(transformed, "sudo apt update");
    }

    #[test]
    fn test_transform_sudo_command_with_non_sudo_is_unchanged() {
        let transformed =
            transform_sudo_command_with_password("echo hello", Some("secret-password"));
        assert_eq!(transformed, "echo hello");
    }

    #[test]
    fn test_format_command_output() {
        let output = CommandOutput {
            exit_code: 0,
            stdout: "hello".to_string(),
            stderr: String::new(),
        };
        assert_eq!(format_command_output(&output), "hello");

        let output_with_stderr = CommandOutput {
            exit_code: 1,
            stdout: "out".to_string(),
            stderr: "err".to_string(),
        };
        let formatted = format_command_output(&output_with_stderr);
        assert!(formatted.contains("out"));
        assert!(formatted.contains("err"));
        assert!(formatted.contains("exit code: 1"));
    }

    #[test]
    fn format_command_output_strips_terminal_escapes() {
        let output = CommandOutput {
            exit_code: 2,
            stdout: "\x1b[32m#!/usr/bin/env python3\x1b[0m\nprint(1)".to_string(),
            stderr: "\x1b[31merror\x1b[0m \x1b]0;title\x07".to_string(),
        };

        assert_eq!(
            format_command_output(&output),
            "#!/usr/bin/env python3\nprint(1)\n--- STDERR ---\nerror \n[exit code: 2]"
        );
    }

    #[test]
    fn format_command_output_redacts_secret_assignments() {
        let secret = format!("sk-{}", "a".repeat(30));
        let output = CommandOutput {
            exit_code: 0,
            stdout: format!("OPENAI_API_KEY={secret}\nvisible=1"),
            stderr: String::new(),
        };

        let formatted = format_command_output(&output);

        assert!(!formatted.contains(&secret));
        assert!(formatted.contains("OPENAI_API_KEY=<redacted>"));
        assert!(formatted.contains("visible=1"));
    }

    #[test]
    fn format_command_output_redacts_bare_secret_lines() {
        let secret = format!("ghp_{}", "A".repeat(36));
        let output = CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("before\n{secret}\nafter"),
        };

        let formatted = format_command_output(&output);

        assert!(!formatted.contains(&secret));
        assert!(formatted.contains("before"));
        assert!(formatted.contains("[redacted secret output]"));
        assert!(formatted.contains("after"));
        assert!(formatted.contains("[exit code: 1]"));
    }

    #[test]
    fn terminal_handler_nonzero_exit_code_is_output_not_tool_failure() {
        let _env_lock = lock_env();
        let _sudo = EnvGuard::remove("SUDO_PASSWORD");
        let handler = TerminalHandler::new(Arc::new(NonzeroExitBackend));

        let rendered = block_on(handler.execute(json!({"command": "false"})))
            .expect("nonzero terminal exits should be returned to the model");

        assert!(rendered.contains("stdout from false"));
        assert!(rendered.contains("stderr from false"));
        assert!(rendered.contains("[exit code: 7]"));
    }

    #[test]
    fn format_command_output_for_command_normalizes_and_skips_rtk_double_compression() {
        let long_out = (1..=300)
            .map(|i| format!("step {i} completed ok"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let output = CommandOutput {
            exit_code: 0,
            stdout: long_out.clone(),
            stderr: "minor stderr\n".to_string(),
        };
        let norm = format_command_output_for_command("cargo build", &output);
        assert!(norm.contains("showing 118 head, 79 tail"), "{norm}");
        assert!(norm.contains("\n--- STDERR ---\nminor stderr\n"));

        let bypass = format_command_output_for_command("rtk cargo build", &output);
        assert_eq!(
            bypass,
            format!("{long_out}\n--- STDERR ---\nminor stderr\n")
        );

        let empty_ok = CommandOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        };
        assert_eq!(
            format_command_output_for_command("true", &empty_ok),
            "[exit code: 0]"
        );
    }

    #[test]
    fn edge_cases_for_bg_operator_task_cwd_coercion_env_guard_and_mock_backends() {
        assert!(!has_unquoted_trailing_background_operator("echo hi \\&"));
        assert!(has_unquoted_trailing_background_operator("echo hi \\\\&"));

        let handler = TerminalHandler::new(Arc::new(MockBackend));
        handler.set_task_cwd("  ", "/tmp");
        handler.set_task_cwd("t1", "  ");
        assert!(handler.task_cwd("  ").is_none());

        assert_eq!(
            coerce_string_param(&json!({"k": true}), "k").as_deref(),
            Some("true")
        );
        assert_eq!(
            coerce_string_param(&json!({"k": [1, 2]}), "k").as_deref(),
            Some("[1,2]")
        );

        block_on(async {
            assert!(matches!(
                handler.execute(json!({})).await,
                Err(ToolError::InvalidParams(_))
            ));
            let out = handler
                .execute(json!({"command": "echo ok", "pty": true}))
                .await
                .unwrap();
            assert!(out.contains("echo ok"));

            let rec = RecordingBackend::default();
            let backends: [&dyn TerminalBackend; 3] = [&MockBackend, &NonzeroExitBackend, &rec];
            for backend in backends {
                let _ = backend
                    .execute_command("echo hi", None, None, false, false)
                    .await
                    .unwrap();
                assert_eq!(backend.read_file("a", None, None).await.unwrap(), "");
                backend.write_file("a", "b").await.unwrap();
                assert!(backend.file_exists("a").await.unwrap());
            }
        });

        let _lock = lock_env();
        let _outer = EnvGuard::set("HERMES_TERMINAL_TEST_VAR", "one");
        {
            let _inner = EnvGuard::set("HERMES_TERMINAL_TEST_VAR", "two");
            assert_eq!(
                std::env::var("HERMES_TERMINAL_TEST_VAR").as_deref(),
                Ok("two")
            );
        }
        assert_eq!(
            std::env::var("HERMES_TERMINAL_TEST_VAR").as_deref(),
            Ok("one")
        );
    }
}

#[cfg(test)]
#[path = "terminal_output_window_tests.rs"]
mod output_window_tests;
