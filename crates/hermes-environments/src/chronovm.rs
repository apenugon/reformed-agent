// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Opt-in ChronoVM bare-metal Linux KVM microVM terminal backend.
//!
//! Connects to ChronoVM Edge v1 (`https://chronovm.com` by default, overridable
//! with `CHRONOVM_BASE_URL` for HTTPS or loopback HTTP test fixtures) using
//! `CHRONOVM_API_KEY` sent strictly via `Authorization: Bearer` headers.
//!
//! ## Sandbox ownership (created vs attached)
//!
//! - If `sandbox_id` (or `CHRONOVM_SANDBOX_ID`) is supplied, the backend
//!   **attaches** to that existing sandbox (`is_attached() == true`). Calling
//!   [`ChronoVmBackend::cleanup`] never deletes an attached sandbox.
//! - If no sandbox ID is supplied, the backend lazily **creates** a microVM on
//!   first operation via `POST /edge/v1/sandboxes` (`is_owned() == true`).
//!   Calling [`ChronoVmBackend::cleanup`] sends `DELETE /edge/v1/sandboxes/{id}`
//!   and releases the owned ID.
//!
//! ## Execution modes (`stdin`, `background`, `pty`)
//!
//! ChronoVM Edge `/exec` executes single-shot foreground commands inside the
//! microVM with no interactive terminal channel:
//!
//! - **`stdin`:** [`TerminalBackend::execute_command`] has no stdin parameter;
//!   commands run non-interactively with stdin closed (`/dev/null`).
//! - **`background == true`:** unsupported; returns [`AgentError::Config`]
//!   without contacting the API or running locally.
//! - **`pty == true`:** unsupported; returns [`AgentError::Config`] without
//!   contacting the API or running locally.
//!
//! ## Credential hygiene
//!
//! `CHRONOVM_API_KEY` is transmitted exclusively in the `Authorization: Bearer`
//! HTTP header with HTTP redirects disabled (`reqwest::redirect::Policy::none`).
//! It is never interpolated into shell commands, query strings, logs, `Debug`
//! output, or [`AgentError`] messages.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::redirect::Policy;
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, Url};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use hermes_core::{AgentError, CommandOutput, TerminalBackend};

const DEFAULT_BASE_URL: &str = "https://chronovm.com";
const DEFAULT_IMAGE: &str = "ubuntu-24.04";
const DEFAULT_VCPUS: u32 = 4;
const DEFAULT_MEM_MIB: u32 = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
enum SandboxOwnership {
    /// Existing sandbox explicitly provided by the caller (`CHRONOVM_SANDBOX_ID`).
    /// Never deleted by [`ChronoVmBackend::cleanup`].
    Attached(String),
    /// Created on demand by this backend (`POST /edge/v1/sandboxes`).
    /// Deleted by [`ChronoVmBackend::cleanup`].
    Owned(Option<String>),
}

/// Terminal backend for ChronoVM Edge v1 bare-metal KVM microVMs.
pub struct ChronoVmBackend {
    base_url: Result<Url, &'static str>,
    api_key: Option<String>,
    image: String,
    vcpus: u32,
    mem_mib: u32,
    default_timeout: u64,
    max_output_size: usize,
    sandbox: Mutex<SandboxOwnership>,
    attached: bool,
    invalid_sandbox_id: Option<&'static str>,
    client: Client,
}

impl fmt::Debug for ChronoVmBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChronoVmBackend")
            .field("base_url", &self.base_url.as_ref().map(Url::as_str))
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("image", &self.image)
            .field("vcpus", &self.vcpus)
            .field("mem_mib", &self.mem_mib)
            .field("default_timeout", &self.default_timeout)
            .field("max_output_size", &self.max_output_size)
            .field("attached", &self.attached)
            .finish()
    }
}

impl ChronoVmBackend {
    /// Construct a ChronoVM backend.
    ///
    /// Missing parameters fall back to environment variables:
    /// - `CHRONOVM_BASE_URL` (defaults to `https://chronovm.com`)
    /// - `CHRONOVM_API_KEY` (required when performing API requests)
    /// - `CHRONOVM_SANDBOX_ID` (if set, attaches to that sandbox without owning its lifecycle)
    /// - `CHRONOVM_IMAGE` (defaults to `ubuntu-24.04`)
    /// - `CHRONOVM_VCPUS` (defaults to `4`, clamped to `1..=32`)
    /// - `CHRONOVM_MEM_MIB` (defaults to `2048`, clamped to `256..=65536`)
    pub fn new(
        base_url: Option<String>,
        api_key: Option<String>,
        sandbox_id: Option<String>,
        default_timeout: u64,
        max_output_size: usize,
    ) -> Self {
        let base_url_raw = non_empty_or_env(base_url, "CHRONOVM_BASE_URL")
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned());
        let (ownership, attached, invalid_sandbox_id) =
            resolve_ownership(non_empty_or_env(sandbox_id, "CHRONOVM_SANDBOX_ID"));

        Self {
            base_url: validate_base_url(&base_url_raw),
            api_key: non_empty_or_env(api_key, "CHRONOVM_API_KEY"),
            image: non_empty_or_env(None, "CHRONOVM_IMAGE")
                .unwrap_or_else(|| DEFAULT_IMAGE.to_owned()),
            vcpus: env_u32("CHRONOVM_VCPUS", DEFAULT_VCPUS).clamp(1, 32),
            mem_mib: env_u32("CHRONOVM_MEM_MIB", DEFAULT_MEM_MIB).clamp(256, 65_536),
            default_timeout,
            max_output_size,
            sandbox: Mutex::new(ownership),
            attached,
            invalid_sandbox_id,
            client: Client::builder()
                .redirect(Policy::none())
                .build()
                .expect("initialise ChronoVM HTTP client"),
        }
    }

    /// Override the rootfs image used when creating sandboxes on demand.
    pub fn with_image(mut self, image: impl Into<String>) -> Self {
        let image = image.into();
        if !image.trim().is_empty() {
            self.image = image;
        }
        self
    }

    /// Override vCPU count and memory (MiB) used when creating sandboxes on demand.
    pub fn with_resources(mut self, vcpus: u32, mem_mib: u32) -> Self {
        self.vcpus = vcpus.clamp(1, 32);
        self.mem_mib = mem_mib.clamp(256, 65_536);
        self
    }

    /// Returns `true` if this backend was configured to attach to an existing
    /// user-managed sandbox rather than creating one on demand.
    pub fn is_attached(&self) -> bool {
        self.attached
    }

    /// Returns the currently active sandbox ID (attached or lazily created), if any.
    pub async fn sandbox_id(&self) -> Option<String> {
        match &*self.sandbox.lock().await {
            SandboxOwnership::Attached(id) => Some(id.clone()),
            SandboxOwnership::Owned(id) => id.clone(),
        }
    }

    /// Destroy the sandbox if and only if this backend created it.
    ///
    /// Returns `Ok(true)` if an owned sandbox was deleted, or `Ok(false)` if
    /// the backend attached to a user-provided sandbox or never created one.
    pub async fn cleanup(&self) -> Result<bool, AgentError> {
        let vm_id = {
            let guard = self.sandbox.lock().await;
            match &*guard {
                SandboxOwnership::Attached(_) => return Ok(false),
                SandboxOwnership::Owned(None) => return Ok(false),
                SandboxOwnership::Owned(Some(id)) => id.clone(),
            }
        };

        let response = self
            .request(
                Method::DELETE,
                &["edge", "v1", "sandboxes", &vm_id],
                self.default_timeout.max(10),
            )?
            .send()
            .await
            .map_err(|error| request_error("cleanup", error))?;

        if response.status() != StatusCode::NOT_FOUND {
            checked(response, "cleanup")?;
        }

        let mut guard = self.sandbox.lock().await;
        if let SandboxOwnership::Owned(slot) = &mut *guard {
            if slot.as_deref() == Some(vm_id.as_str()) {
                *slot = None;
            }
        }
        Ok(true)
    }

    fn request(
        &self,
        method: Method,
        segments: &[&str],
        timeout_secs: u64,
    ) -> Result<RequestBuilder, AgentError> {
        if let Some(err) = self.invalid_sandbox_id {
            return Err(AgentError::Config(err.into()));
        }
        let mut url = self
            .base_url
            .as_ref()
            .map_err(|message| AgentError::Config((*message).into()))?
            .clone();
        let api_key = self
            .api_key
            .as_deref()
            .filter(|key| !key.trim().is_empty())
            .ok_or_else(|| AgentError::Config("CHRONOVM_API_KEY is required".into()))?;
        url.path_segments_mut()
            .map_err(|_| AgentError::Config("Invalid ChronoVM base URL path".into()))?
            .pop_if_empty()
            .extend(segments.iter().copied());
        Ok(self
            .client
            .request(method, url)
            .bearer_auth(api_key)
            .timeout(Duration::from_secs(timeout_secs.max(1))))
    }

    async fn ensure_sandbox(&self) -> Result<String, AgentError> {
        if let Some(err) = self.invalid_sandbox_id {
            return Err(AgentError::Config(err.into()));
        }
        let mut guard = self.sandbox.lock().await;
        match &mut *guard {
            SandboxOwnership::Attached(id) => Ok(id.clone()),
            SandboxOwnership::Owned(Some(id)) => Ok(id.clone()),
            SandboxOwnership::Owned(slot @ None) => {
                let response = self
                    .request(
                        Method::POST,
                        &["edge", "v1", "sandboxes"],
                        self.default_timeout.max(10),
                    )?
                    .json(&CreateSandboxRequest {
                        image: &self.image,
                        vcpus: self.vcpus,
                        mem_mib: self.mem_mib,
                    })
                    .send()
                    .await
                    .map_err(|error| request_error("create sandbox", error))?;
                let created = checked(response, "create sandbox")?
                    .json::<CreateSandboxResponse>()
                    .await
                    .map_err(|error| request_error("create sandbox response", error))?;
                let raw_id = created.vm_id.or(created.id).ok_or_else(|| {
                    AgentError::Io("ChronoVM create response missing vm_id".into())
                })?;
                let id = validate_sandbox_id(&raw_id).map_err(|msg| {
                    AgentError::Io(format!("ChronoVM returned invalid vm_id: {msg}"))
                })?;
                *slot = Some(id.clone());
                Ok(id)
            }
        }
    }

    async fn exec_raw(
        &self,
        command: &str,
        timeout_secs: u64,
    ) -> Result<CommandOutput, AgentError> {
        let vm_id = self.ensure_sandbox().await?;
        let response = self
            .request(
                Method::POST,
                &["edge", "v1", "sandboxes", &vm_id, "exec"],
                timeout_secs,
            )?
            .json(&ExecRequest {
                command,
                timeout_secs,
            })
            .send()
            .await
            .map_err(|error| request_error("execute", error))?;
        let data = checked(response, "execute")?
            .json::<ExecResponse>()
            .await
            .map_err(|error| request_error("execute response", error))?;
        let (exit_code, stdout, stderr) = match data.daemon {
            Some(d) => (
                d.exit_code.unwrap_or(0),
                d.clean_stdout.or(d.stdout).unwrap_or_default(),
                d.stderr.unwrap_or_default(),
            ),
            None => (
                data.exit_code.unwrap_or(0),
                data.clean_stdout.or(data.stdout).unwrap_or_default(),
                data.stderr.unwrap_or_default(),
            ),
        };
        Ok(CommandOutput {
            exit_code,
            stdout,
            stderr,
        })
    }
}

fn non_empty_or_env(explicit: Option<String>, env_var: &str) -> Option<String> {
    explicit
        .or_else(|| std::env::var(env_var).ok())
        .filter(|v| !v.trim().is_empty())
}

fn env_u32(env_var: &str, default: u32) -> u32 {
    std::env::var(env_var)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

fn resolve_ownership(raw: Option<String>) -> (SandboxOwnership, bool, Option<&'static str>) {
    match raw {
        Some(id_raw) => match validate_sandbox_id(&id_raw) {
            Ok(id) => (SandboxOwnership::Attached(id), true, None),
            Err(msg) => (SandboxOwnership::Owned(None), true, Some(msg)),
        },
        None => (SandboxOwnership::Owned(None), false, None),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    })
}

fn has_allowed_scheme(url: &Url) -> bool {
    url.scheme() == "https" || (url.scheme() == "http" && is_loopback_host(url))
}

fn has_clean_url_parts(url: &Url) -> bool {
    url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn validate_base_url(raw: &str) -> Result<Url, &'static str> {
    let url = Url::parse(raw.trim()).map_err(|_| "Invalid ChronoVM base URL")?;
    if !has_allowed_scheme(&url) || !has_clean_url_parts(&url) {
        return Err(
            "ChronoVM base URL must be HTTPS, or HTTP on loopback, without user information, query or fragment",
        );
    }
    Ok(url)
}

fn validate_sandbox_id(raw: &str) -> Result<String, &'static str> {
    let id = raw.trim();
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("CHRONOVM_SANDBOX_ID must contain only ASCII letters, digits, '-' or '_'");
    }
    Ok(id.to_owned())
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &path[..idx],
    }
}

fn truncate_output(stdout: &mut String, stderr: &mut String, max_output_size: usize) {
    let stdout_limit = stdout.floor_char_boundary(max_output_size.min(stdout.len()));
    stdout.truncate(stdout_limit);
    let remaining = max_output_size.saturating_sub(stdout.len());
    let stderr_limit = stderr.floor_char_boundary(remaining.min(stderr.len()));
    stderr.truncate(stderr_limit);
}

#[derive(Serialize)]
struct CreateSandboxRequest<'a> {
    image: &'a str,
    vcpus: u32,
    mem_mib: u32,
}

#[derive(Deserialize)]
struct CreateSandboxResponse {
    vm_id: Option<String>,
    id: Option<String>,
}

#[derive(Serialize)]
struct ExecRequest<'a> {
    command: &'a str,
    timeout_secs: u64,
}

#[derive(Deserialize)]
struct ExecDaemonPayload {
    exit_code: Option<i32>,
    clean_stdout: Option<String>,
    stdout: Option<String>,
    stderr: Option<String>,
}

#[derive(Deserialize)]
struct ExecResponse {
    daemon: Option<ExecDaemonPayload>,
    exit_code: Option<i32>,
    clean_stdout: Option<String>,
    stdout: Option<String>,
    stderr: Option<String>,
}

fn request_error(operation: &str, error: reqwest::Error) -> AgentError {
    if error.is_timeout() {
        AgentError::Timeout(format!("ChronoVM {operation} timed out"))
    } else {
        AgentError::Io(format!("ChronoVM {operation} request failed"))
    }
}

fn checked(response: Response, operation: &str) -> Result<Response, AgentError> {
    let status = response.status();
    if status == StatusCode::REQUEST_TIMEOUT || status == StatusCode::GATEWAY_TIMEOUT {
        return Err(AgentError::Timeout(format!(
            "ChronoVM {operation} timed out"
        )));
    }
    if !status.is_success() {
        return Err(AgentError::Io(format!(
            "ChronoVM {operation} returned {status}"
        )));
    }
    Ok(response)
}

#[async_trait]
impl TerminalBackend for ChronoVmBackend {
    async fn execute_command(
        &self,
        command: &str,
        timeout: Option<u64>,
        workdir: Option<&str>,
        background: bool,
        pty: bool,
    ) -> Result<CommandOutput, AgentError> {
        if background {
            return Err(AgentError::Config(
                "ChronoVM backend does not support background=true commands; Edge /exec is foreground single-shot only"
                    .into(),
            ));
        }
        if pty {
            return Err(AgentError::Config(
                "ChronoVM backend does not support pty=true interactive sessions; Edge /exec is non-interactive with no PTY or stdin channel"
                    .into(),
            ));
        }

        let timeout_secs = timeout.unwrap_or(self.default_timeout).max(1);
        let full_command = match workdir.map(str::trim).filter(|d| !d.is_empty()) {
            Some(dir) => format!("cd {} && {command}", sh_quote(dir)),
            None => command.to_owned(),
        };

        let mut output = self.exec_raw(&full_command, timeout_secs).await?;
        truncate_output(&mut output.stdout, &mut output.stderr, self.max_output_size);
        Ok(output)
    }

    async fn read_file(
        &self,
        path: &str,
        offset: Option<u64>,
        limit: Option<u64>,
    ) -> Result<String, AgentError> {
        let cmd = format!("base64 -w0 -- {}", sh_quote(path));
        let output = self.exec_raw(&cmd, self.default_timeout.max(1)).await?;
        if output.exit_code != 0 {
            return Err(AgentError::Io(format!(
                "ChronoVM read_file failed for '{path}' (exit {})",
                output.exit_code
            )));
        }
        let bytes = base64_decode(&output.stdout)
            .map_err(|msg| AgentError::Io(format!("ChronoVM read_file decode failed: {msg}")))?;
        let content = String::from_utf8(bytes)
            .map_err(|_| AgentError::Io(format!("ChronoVM file '{path}' is not valid UTF-8")))?;

        if offset.is_none() && limit.is_none() {
            return Ok(content);
        }

        let start = usize::try_from(offset.unwrap_or(0)).unwrap_or(usize::MAX);
        let count = limit
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX);
        Ok(content
            .lines()
            .skip(start)
            .take(count)
            .collect::<Vec<_>>()
            .join("\n"))
    }

    async fn write_file(&self, path: &str, content: &str) -> Result<(), AgentError> {
        let encoded = base64_encode(content.as_bytes());
        let parent = parent_dir(path);
        let cmd = format!(
            "mkdir -p -- {} && printf '%s' {} | base64 -d > {}",
            sh_quote(parent),
            sh_quote(&encoded),
            sh_quote(path),
        );
        let output = self.exec_raw(&cmd, self.default_timeout.max(1)).await?;
        if output.exit_code != 0 {
            return Err(AgentError::Io(format!(
                "ChronoVM write_file failed for '{path}' (exit {})",
                output.exit_code
            )));
        }
        Ok(())
    }

    async fn file_exists(&self, path: &str) -> Result<bool, AgentError> {
        let cmd = format!("test -e -- {}", sh_quote(path));
        let output = self.exec_raw(&cmd, self.default_timeout.max(1)).await?;
        Ok(output.exit_code == 0)
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64_TABLE[(n & 0x3f) as usize] as char);
    }
    if rem.len() == 1 {
        let n = (rem[0] as u32) << 16;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem.len() == 2 {
        let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

fn decode_b64_byte(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character"),
    }
}

fn decode_b64_quad(quad: &[u8; 4], out: &mut Vec<u8>) -> Result<(), &'static str> {
    let mut vals = [0u8; 4];
    let mut pad = 0usize;
    for (i, &b) in quad.iter().enumerate() {
        if b == b'=' {
            pad += 1;
        } else if pad > 0 {
            return Err("unexpected non-padding byte after '='");
        } else {
            vals[i] = decode_b64_byte(b)?;
        }
    }
    if pad > 2 {
        return Err("invalid base64 padding");
    }
    out.push((vals[0] << 2) | (vals[1] >> 4));
    if pad < 2 {
        out.push((vals[1] << 4) | (vals[2] >> 2));
    }
    if pad == 0 {
        out.push((vals[2] << 6) | vals[3]);
    }
    Ok(())
}

fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let filtered: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !filtered.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    for quad in filtered.as_chunks::<4>().0 {
        decode_b64_quad(quad, &mut out)?;
    }
    Ok(out)
}
