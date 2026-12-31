// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Runtime wiring helpers for swapping signal backends to live implementations.

use std::collections::HashSet;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use hermes_config::GatewayConfig;
use hermes_core::ToolHandler;
use hermes_cron::{CronScheduler, ScheduledCronjobBackend};
use hermes_gateway::tool_backends::GatewayMessagingBackend;
use hermes_gateway::Gateway;
use hermes_mcp::{McpManager, McpServerConfig};
use hermes_tools::tools::clarify::{ClarifyBackend, ClarifyHandler};
use hermes_tools::tools::cronjob::CronjobHandler;
use hermes_tools::tools::messaging::SendMessageHandler;
use hermes_tools::ToolRegistry;
use serde_json::json;

use crate::mcp_config::{load_mcp_config_if_exists, McpConfig};

/// Upper bound on MCP discovery when a session starts: the 60-second default
/// `connect_timeout` given in the Nix setup and bundled MCP skill docs.
const MCP_STARTUP_TIMEOUT: Duration = Duration::from_secs(60);

fn register_runtime_tool(
    tool_registry: &Arc<ToolRegistry>,
    name: &str,
    toolset: &str,
    handler: Arc<dyn ToolHandler>,
    description: &str,
    emoji: &str,
) {
    // Runtime backends intentionally replace baseline tool handlers.
    // Deregister first to avoid noisy overwrite warnings in interactive TUI sessions.
    let _ = tool_registry.deregister(name);
    let schema = handler.schema();
    tool_registry.register(
        name,
        toolset,
        schema,
        handler,
        Arc::new(|| true),
        vec![],
        true,
        description,
        emoji,
        None,
    );
}

/// Replace `send_message` signal backend with a live gateway-backed sender.
pub fn wire_gateway_messaging_backend(tool_registry: &Arc<ToolRegistry>, gateway: Arc<Gateway>) {
    let backend = Arc::new(GatewayMessagingBackend::new(gateway));
    let handler: Arc<dyn ToolHandler> = Arc::new(SendMessageHandler::new(backend));
    register_runtime_tool(
        tool_registry,
        "send_message",
        "messaging",
        handler,
        "Send a message to a recipient on a specific platform.",
        "💬",
    );
}

/// Snapshot the same authorised tool scope as direct local CLI creation.
pub fn local_cron_owner(cfg: &GatewayConfig) -> hermes_cron::CronJobOwner {
    hermes_cron::CronJobOwner::local_cli(hermes_cron::configured_cron_tool_scope(cfg))
}

/// A shared gateway registry cannot assign a local identity to remote callers, so its `cronjob`
/// tool has no creator and refuses every action.
pub fn wire_cron_scheduler_backend(
    tool_registry: &Arc<ToolRegistry>,
    scheduler: Arc<CronScheduler>,
) {
    register_cronjob_tool(tool_registry, ScheduledCronjobBackend::new(scheduler));
}

/// Register `cronjob` over `backend`.
pub fn register_cronjob_tool(tool_registry: &Arc<ToolRegistry>, backend: ScheduledCronjobBackend) {
    let handler: Arc<dyn ToolHandler> = Arc::new(CronjobHandler::new(Arc::new(backend)));
    register_runtime_tool(
        tool_registry,
        "cronjob",
        "cronjob",
        handler,
        "Manage cron jobs: create, list, update, pause, resume, remove, or run scheduled tasks.",
        "⏰",
    );
}

/// Clarify backend for CLI/stdio runtimes.
///
/// Behavior:
/// - Interactive terminal: prompt for an answer.
/// - Non-interactive: use `HERMES_CLARIFY_AUTO_ANSWER` when set, otherwise first
///   choice when available, otherwise return an error.
pub struct StdioClarifyBackend;

impl StdioClarifyBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for StdioClarifyBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// The answer `HERMES_CLARIFY_AUTO_ANSWER` gives to every question, if it is set.
fn clarify_auto_answer() -> Option<String> {
    std::env::var("HERMES_CLARIFY_AUTO_ANSWER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Clarify backend for the terminal interface. Its own key reader holds standard input, so a
/// question read from there would hang and block Ctrl+C. The model asks in its reply instead.
struct TuiClarifyBackend;

#[async_trait]
impl ClarifyBackend for TuiClarifyBackend {
    async fn ask(
        &self,
        question: &str,
        choices: Option<&[String]>,
    ) -> Result<String, hermes_core::ToolError> {
        if clarify_auto_answer().is_some() {
            return StdioClarifyBackend.ask(question, choices).await;
        }
        Err(hermes_core::ToolError::ExecutionFailed(
            "The terminal interface cannot show a clarify question. Ask it in your reply, with \
             any choices, and end your turn. The user answers in the next message."
                .to_string(),
        ))
    }
}

#[async_trait]
impl ClarifyBackend for StdioClarifyBackend {
    async fn ask(
        &self,
        question: &str,
        choices: Option<&[String]>,
    ) -> Result<String, hermes_core::ToolError> {
        let choices_vec = choices.map(|c| c.to_vec()).unwrap_or_default();
        let auto_answer = clarify_auto_answer();

        if auto_answer.is_some() || !std::io::stdin().is_terminal() {
            let answer = auto_answer
                .or_else(|| choices_vec.first().cloned())
                .ok_or_else(|| {
                    hermes_core::ToolError::ExecutionFailed(
                        "clarify requires interactive terminal input or HERMES_CLARIFY_AUTO_ANSWER"
                            .to_string(),
                    )
                })?;
            return Ok(json!({
                "type": "clarify_response",
                "question": question,
                "answer": answer,
                "source": "non_interactive_fallback",
            })
            .to_string());
        }

        let question_owned = question.to_string();
        let task = tokio::task::spawn_blocking(move || {
            {
                let mut stderr = std::io::stderr().lock();
                write_clarify_prompt(&question_owned, &choices_vec, &mut stderr)?;
            }
            let mut stdin = std::io::stdin().lock();
            read_clarify_answer(&choices_vec, &mut stdin)
        })
        .await
        .map_err(clarify_join_err)??;

        Ok(json!({
            "type": "clarify_response",
            "question": question,
            "answer": task,
            "source": "stdio",
        })
        .to_string())
    }
}

fn clarify_join_err(e: tokio::task::JoinError) -> hermes_core::ToolError {
    hermes_core::ToolError::ExecutionFailed(format!("clarify join failed: {e}"))
}

fn write_clarify_prompt(
    question: &str,
    choices_vec: &[String],
    writer: &mut impl std::io::Write,
) -> Result<(), hermes_core::ToolError> {
    let write_err =
        |e| hermes_core::ToolError::ExecutionFailed(format!("clarify write failed: {e}"));
    writeln!(writer, "\n[clarify] {question}").map_err(write_err)?;
    if !choices_vec.is_empty() {
        writeln!(writer, "[clarify] choices:").map_err(write_err)?;
        for (idx, choice) in choices_vec.iter().enumerate() {
            writeln!(writer, "  {}. {}", idx + 1, choice).map_err(write_err)?;
        }
    }
    write!(writer, "[clarify] answer> ").map_err(write_err)?;
    writer
        .flush()
        .map_err(|e| hermes_core::ToolError::ExecutionFailed(format!("clarify flush failed: {e}")))
}

fn read_clarify_answer(
    choices_vec: &[String],
    reader: &mut impl std::io::BufRead,
) -> Result<String, hermes_core::ToolError> {
    let mut input = String::new();
    reader.read_line(&mut input).map_err(|e| {
        hermes_core::ToolError::ExecutionFailed(format!("clarify read failed: {e}"))
    })?;

    let trimmed = input.trim();
    if trimmed.is_empty() {
        return choices_vec.first().cloned().ok_or_else(|| {
            hermes_core::ToolError::ExecutionFailed(
                "empty clarify response with no fallback choices".to_string(),
            )
        });
    }
    if let Ok(n) = trimmed.parse::<usize>() {
        if n >= 1 && n <= choices_vec.len() {
            return Ok(choices_vec[n - 1].clone());
        }
    }
    Ok(trimmed.to_string())
}

/// Replace `clarify` signal backend with a stdio-backed clarify flow.
pub fn wire_stdio_clarify_backend(tool_registry: &Arc<ToolRegistry>) {
    wire_clarify_backend(tool_registry, Arc::new(StdioClarifyBackend::new()));
}

/// Replace `clarify` signal backend with the terminal interface's, which never reads its input.
pub(crate) fn wire_tui_clarify_backend(tool_registry: &Arc<ToolRegistry>) {
    wire_clarify_backend(tool_registry, Arc::new(TuiClarifyBackend));
}

fn wire_clarify_backend(tool_registry: &Arc<ToolRegistry>, backend: Arc<dyn ClarifyBackend>) {
    let handler: Arc<dyn ToolHandler> = Arc::new(ClarifyHandler::new(backend));
    register_runtime_tool(
        tool_registry,
        "clarify",
        "clarify",
        handler,
        "Ask the user a clarification question. Optionally provide choices for the user to select from.",
        "❓",
    );
}

/// Launch configs for the servers listed under `mcp_servers` in config.yaml.
///
/// config.yaml holds each server's URL or command line. `hermes mcp add` also
/// writes a `mcp_servers.json` record, which alone keeps `args`, `env` and
/// `enabled`; a same-named record applies only while it names the same target.
pub(crate) fn session_mcp_server_configs(
    servers: &[hermes_config::McpServerEntry],
    records: Option<&McpConfig>,
) -> Vec<(String, McpServerConfig)> {
    let mut configs = Vec::new();
    for server in servers {
        let name = server.name.trim();
        if name.is_empty() {
            tracing::warn!("Skipping an MCP server in config.yaml with no name");
            continue;
        }
        let url = server
            .url
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let command = server
            .command
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let (mut config, target) = match (url, command) {
            (Some(url), _) => (McpServerConfig::http(url), url),
            (None, Some(command)) => (McpServerConfig::stdio(command, Vec::new()), command),
            (None, None) => {
                tracing::warn!("Skipping MCP server '{name}': it has neither 'command' nor 'url'");
                continue;
            }
        };
        config.supports_parallel_tool_calls = server.supports_parallel_tool_calls;
        config.keepalive_interval = server.keepalive_interval;
        config.allowed_tools = server.allowed_tools.clone();
        config.denied_tools = server.denied_tools.clone();
        if url.is_some() {
            config.headers = server.headers.clone().into_iter().collect();
            config.modern_http = server.modern_http;
        } else {
            config.stdio_mode = server.stdio_mode;
        }

        if let Some(record) = records.and_then(|records| records.get(name)) {
            let record_command = record.command.as_deref().unwrap_or_default();
            let record_line = std::iter::once(record_command)
                .chain(record.args.iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join(" ");
            // A config.yaml command naming an existing file is the whole
            // executable path, never a command line the record may split.
            let same_line = target == record_line && !Path::new(target).is_file();
            let same_target = match record.url.as_deref() {
                Some(record_url) => url == Some(record_url),
                None => url.is_none() && (target == record_command || same_line),
            };
            if !same_target {
                tracing::warn!(
                    "MCP server '{name}': mcp_servers.json names a different target; using config.yaml"
                );
            } else if !record.enabled {
                continue;
            } else {
                if url.is_none() {
                    config.command = Some(record_command.to_string());
                    config.args = record.args.clone();
                    config.stdio_mode = config.stdio_mode.or(record.stdio_mode);
                } else {
                    config.modern_http = config.modern_http.or(record.modern_http);
                }
                config.env = record.env.clone().into_iter().collect();
                // YAML overrides the stored allowlist, even when empty. Denials accumulate.
                if config.allowed_tools.is_none() {
                    config.allowed_tools = record.allowed_tools.clone();
                }
                for denied in &record.denied_tools {
                    if !config.denied_tools.contains(denied) {
                        config.denied_tools.push(denied.clone());
                    }
                }
            }
        }
        if config.allowed_tools.is_some() || !config.denied_tools.is_empty() {
            config = config.with_server_name(name);
        }
        configs.push((name.to_string(), config));
    }
    configs
}

/// Controls when configured MCP servers connect for an [`crate::App`] session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpStartupMode {
    /// Connect configured MCP servers before returning from construction.
    Eager,
    /// Defer connecting configured MCP servers until a command or agent turn
    /// needs MCP tools (`/tools`, `/reload`, or LLM inference).
    OnDemand,
    /// Connect configured MCP servers in a background task during startup so
    /// interactive boot does not block on slow or unreachable servers.
    Background,
}

struct McpPendingDiscovery {
    tool_registry: Arc<ToolRegistry>,
    servers: Vec<(String, McpServerConfig)>,
    timeout: Duration,
    done_tx: tokio::sync::watch::Sender<bool>,
}

struct McpStartupState {
    pending: Option<McpPendingDiscovery>,
    abort_handle: Option<tokio::task::AbortHandle>,
}

struct McpStartupInner {
    state: StdMutex<McpStartupState>,
    done_rx: tokio::sync::watch::Receiver<bool>,
    tools_epoch: Arc<AtomicU64>,
}

impl Drop for McpStartupInner {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut() {
            if let Some(handle) = state.abort_handle.take() {
                handle.abort();
            }
        }
    }
}

/// Shared handle to deferred or background MCP discovery for an `App` session.
///
/// Cloning shares the same discovery task so cloning `App` never starts
/// duplicate connections. Dropping the last handle aborts any in-flight
/// discovery task immediately so early exit never hangs or leaks stdio children.
#[derive(Clone)]
pub(crate) struct McpStartupHandle {
    inner: Arc<McpStartupInner>,
}

impl McpStartupHandle {
    fn new(
        tool_registry: Arc<ToolRegistry>,
        servers: Vec<(String, McpServerConfig)>,
        timeout: Duration,
        start_immediately: bool,
    ) -> Self {
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        let handle = Self {
            inner: Arc::new(McpStartupInner {
                state: StdMutex::new(McpStartupState {
                    pending: Some(McpPendingDiscovery {
                        tool_registry,
                        servers,
                        timeout,
                        done_tx,
                    }),
                    abort_handle: None,
                }),
                done_rx,
                tools_epoch: Arc::new(AtomicU64::new(0)),
            }),
        };
        if start_immediately {
            handle.ensure_started();
        }
        handle
    }

    fn ensure_started(&self) {
        if let Ok(mut state) = self.inner.state.lock() {
            if let Some(McpPendingDiscovery {
                tool_registry,
                servers,
                timeout,
                done_tx,
            }) = state.pending.take()
            {
                let tools_epoch = Arc::clone(&self.inner.tools_epoch);
                let task = tokio::spawn(async move {
                    connect_mcp_servers_with_timeout(tool_registry, servers, timeout, &tools_epoch)
                        .await;
                    let _ = done_tx.send(true);
                });
                state.abort_handle = Some(task.abort_handle());
            }
        }
    }

    pub(crate) async fn wait_until_ready_or_interrupted(
        &self,
        interrupt: &hermes_agent::InterruptController,
    ) {
        if interrupt.is_interrupted() {
            return;
        }
        self.ensure_started();
        let mut done_rx = self.inner.done_rx.clone();
        tokio::select! {
            biased;
            _ = interrupt.interrupted() => {}
            _ = done_rx.wait_for(|done| *done) => {}
        }
    }

    pub(crate) fn tools_epoch(&self) -> u64 {
        self.inner.tools_epoch.load(Ordering::Acquire)
    }
}

fn prepare_configured_mcp_servers(
    config: &GatewayConfig,
    state_root: &Path,
    tool_registry: &Arc<ToolRegistry>,
) -> Option<Vec<(String, McpServerConfig)>> {
    if config.mcp_servers.is_empty() {
        return None;
    }
    let records = match load_mcp_config_if_exists(&state_root.join("mcp_servers.json")) {
        Ok(records) => records,
        Err(err) => {
            tracing::warn!("Skipping MCP discovery: cannot load launch records: {err}");
            return None;
        }
    };
    let servers = session_mcp_server_configs(&config.mcp_servers, records.as_ref());
    if servers.is_empty() {
        return None;
    }
    if config.mcp_tool_mode == hermes_config::McpToolMode::Gateway {
        // Before connecting, so the tool list is the same whichever servers
        // connect in time.
        let names: Vec<String> = servers.iter().map(|(name, _)| name.clone()).collect();
        hermes_tools::mcp_gateway::register_mcp_gateway(
            tool_registry,
            &names,
            cli_mcp_gateway_scope(config),
        );
    }
    Some(servers)
}

/// Prepare configured MCP servers for an `App` session using non-blocking startup.
///
/// Returns `None` when no MCP servers are configured or launch records fail to load.
pub(crate) fn start_configured_mcp_servers(
    config: &GatewayConfig,
    state_root: &Path,
    tool_registry: &Arc<ToolRegistry>,
    start_immediately: bool,
) -> Option<McpStartupHandle> {
    let servers = prepare_configured_mcp_servers(config, state_root, tool_registry)?;
    Some(McpStartupHandle::new(
        Arc::clone(tool_registry),
        servers,
        MCP_STARTUP_TIMEOUT,
        start_immediately,
    ))
}

/// Connect the MCP servers configured in config.yaml and register their tools
/// in `tool_registry`, as ACP does for the servers its client supplies.
///
/// Servers that fail or time out are logged and skipped. Each registered tool
/// holds its own client, so connections last as long as `tool_registry`.
pub async fn connect_configured_mcp_servers(
    config: &GatewayConfig,
    state_root: &Path,
    tool_registry: &Arc<ToolRegistry>,
) {
    let Some(servers) = prepare_configured_mcp_servers(config, state_root, tool_registry) else {
        return;
    };
    let tools_epoch = AtomicU64::new(0);
    connect_mcp_servers_with_timeout(
        Arc::clone(tool_registry),
        servers,
        MCP_STARTUP_TIMEOUT,
        &tools_epoch,
    )
    .await;
}

async fn connect_mcp_servers_with_timeout(
    tool_registry: Arc<ToolRegistry>,
    servers: Vec<(String, McpServerConfig)>,
    timeout: Duration,
    tools_epoch: &AtomicU64,
) {
    let mut seen_names = HashSet::with_capacity(servers.len());
    let mut join_set = tokio::task::JoinSet::new();
    for (name, server_config) in servers {
        if !seen_names.insert(name.clone()) {
            continue;
        }
        let registry = Arc::clone(&tool_registry);
        join_set.spawn(async move {
            let mut manager = McpManager::new(registry);
            let reports = manager
                .connect_all_parallel(vec![(name.clone(), server_config)])
                .await;
            let connected = reports.first().is_some_and(|report| report.connected);
            (name, connected)
        });
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut connected = Vec::new();
    while let Ok(next) = tokio::time::timeout_at(deadline, join_set.join_next()).await {
        let Some(joined) = next else {
            return;
        };
        if let Ok((name, true)) = joined {
            connected.push(name);
            tools_epoch.fetch_add(1, Ordering::Release);
        }
    }
    drop(join_set);
    let secs = timeout.as_secs();
    tracing::warn!("MCP discovery timed out after {secs}s; continuing with {connected:?}");
}

/// The MCP tools the CLI's gateway may reach under `config`.
fn cli_mcp_gateway_scope(config: &GatewayConfig) -> hermes_tools::mcp_gateway::McpGatewayScope {
    let config = config.clone();
    Arc::new(move |registry: &ToolRegistry| {
        hermes_tool_planning::platform_mcp_tool_names(&config, "cli", &Arc::new(registry.clone()))
    })
}

/// After the session's config changes (`/tools enable|disable`, `/reload`),
/// hold the MCP gateway, if any, to the new config.
pub(crate) fn rescope_cli_mcp_gateway(config: &GatewayConfig, tool_registry: &ToolRegistry) {
    hermes_tools::mcp_gateway::rescope_mcp_gateway(tool_registry, cli_mcp_gateway_scope(config));
}

#[cfg(test)]
mod tests {
    use super::*;

    use async_trait::async_trait;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use hermes_core::{GatewayError, ParseMode, PlatformAdapter, SendMessageOptions};
    use hermes_cron::{CronRunner, FileJobPersistence, MinimalCronLlm};
    use hermes_gateway::{gateway::GatewayConfig, DmManager, SessionManager};
    use tempfile::TempDir;
    use tracing::instrument::WithSubscriber;

    type SentRecord = (String, String, Option<String>, bool);

    struct RecordingAdapter {
        sent: Arc<Mutex<Vec<SentRecord>>>,
        running: bool,
        platform: String,
    }

    impl RecordingAdapter {
        fn new(platform: &str) -> Self {
            Self {
                sent: Arc::new(Mutex::new(Vec::new())),
                running: true,
                platform: platform.to_string(),
            }
        }
    }

    #[async_trait]
    impl PlatformAdapter for RecordingAdapter {
        async fn start(&self) -> Result<(), GatewayError> {
            Ok(())
        }

        async fn stop(&self) -> Result<(), GatewayError> {
            Ok(())
        }

        async fn send_message(
            &self,
            chat_id: &str,
            text: &str,
            _parse_mode: Option<ParseMode>,
        ) -> Result<(), GatewayError> {
            self.sent
                .lock()
                .expect("recording adapter lock poisoned")
                .push((chat_id.to_string(), text.to_string(), None, false));
            Ok(())
        }

        async fn send_message_with_options(
            &self,
            chat_id: &str,
            text: &str,
            _parse_mode: Option<ParseMode>,
            options: SendMessageOptions,
        ) -> Result<(), GatewayError> {
            self.sent
                .lock()
                .expect("recording adapter lock poisoned")
                .push((
                    chat_id.to_string(),
                    text.to_string(),
                    options.thread_id,
                    options.explicit_chat_id,
                ));
            Ok(())
        }

        async fn edit_message(
            &self,
            _chat_id: &str,
            _message_id: &str,
            _text: &str,
        ) -> Result<(), GatewayError> {
            Ok(())
        }

        async fn send_file(
            &self,
            _chat_id: &str,
            _file_path: &str,
            _caption: Option<&str>,
        ) -> Result<(), GatewayError> {
            Ok(())
        }

        fn is_running(&self) -> bool {
            self.running
        }

        fn platform_name(&self) -> &str {
            &self.platform
        }
    }

    #[tokio::test]
    async fn gateway_messaging_backend_sends_real_message() {
        let session_manager = Arc::new(SessionManager::new(
            hermes_config::session::SessionConfig::default(),
        ));
        let dm = DmManager::with_pair_behavior();
        let gateway = Arc::new(Gateway::new(session_manager, dm, GatewayConfig::default()));
        let adapter = Arc::new(RecordingAdapter::new("telegram"));
        let recorder = adapter.sent.clone();
        gateway.register_adapter("telegram", adapter).await;

        let registry = Arc::new(ToolRegistry::new());
        wire_gateway_messaging_backend(&registry, gateway.clone());

        let out = registry
            .dispatch_async(
                "send_message",
                json!({
                    "platform": "telegram",
                    "recipient": "12345",
                    "message": "hello"
                }),
            )
            .await;
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("send_message output should be json");
        assert_eq!(parsed["status"], "sent");

        let sent = recorder.lock().expect("recording lock poisoned");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "12345");
        assert_eq!(sent[0].1, "hello");
        assert_eq!(sent[0].2, None);
        assert!(sent[0].3);
    }

    #[tokio::test]
    async fn gateway_messaging_backend_preserves_slack_thread_id() {
        let session_manager = Arc::new(SessionManager::new(
            hermes_config::session::SessionConfig::default(),
        ));
        let dm = DmManager::with_pair_behavior();
        let gateway = Arc::new(Gateway::new(session_manager, dm, GatewayConfig::default()));
        let adapter = Arc::new(RecordingAdapter::new("slack"));
        let recorder = adapter.sent.clone();
        gateway.register_adapter("slack", adapter).await;

        let registry = Arc::new(ToolRegistry::new());
        wire_gateway_messaging_backend(&registry, gateway.clone());

        let out = registry
            .dispatch_async(
                "send_message",
                json!({
                    "platform": "slack",
                    "recipient": "C123",
                    "message": "reply",
                    "thread_ts": "171234.5"
                }),
            )
            .await;
        let parsed: serde_json::Value =
            serde_json::from_str(&out).expect("send_message output should be json");
        assert_eq!(parsed["status"], "sent");
        assert_eq!(parsed["thread_id"], "171234.5");

        let sent = recorder.lock().expect("recording lock poisoned");
        assert_eq!(
            sent.as_slice(),
            [(
                "C123".to_string(),
                "reply".to_string(),
                Some("171234.5".to_string()),
                true,
            )]
        );
    }

    #[test]
    fn dropping_a_registry_frees_its_runtime_cron_scheduler() {
        let tmp = TempDir::new().expect("tempdir");
        let registry = Arc::new(ToolRegistry::new());
        // The scheduler's runner bridges the tools registered before it.
        wire_stdio_clarify_backend(&registry);
        let scheduler = crate::app::build_runtime_cron_scheduler(
            &hermes_config::GatewayConfig::default(),
            "dynamic",
            tmp.path().to_path_buf(),
            &registry,
        );
        wire_cron_scheduler_backend(&registry, Arc::new(scheduler));
        let weak = registry.downgrade();
        drop(registry);
        assert!(
            weak.upgrade().is_none(),
            "the cronjob tool's runner keeps the registry that holds it alive"
        );
    }

    #[tokio::test]
    async fn cron_scheduler_backend_handles_create_and_list() {
        let tmp = TempDir::new().expect("tempdir");
        let persistence = Arc::new(FileJobPersistence::with_dir(tmp.path().to_path_buf()));

        let empty_tools = Arc::new(crate::app::bridge_tool_registry(&ToolRegistry::new()));
        let runner = Arc::new(CronRunner::new(Arc::new(MinimalCronLlm), empty_tools));
        let scheduler = Arc::new(CronScheduler::new(persistence, runner));

        let registry = Arc::new(ToolRegistry::new());
        register_cronjob_tool(
            &registry,
            ScheduledCronjobBackend::new(scheduler)
                .with_creator(local_cron_owner(&hermes_config::GatewayConfig::default())),
        );

        let create = registry
            .dispatch_async(
                "cronjob",
                json!({
                    "action": "create",
                    "name": "daily-test",
                    "schedule": "0 9 * * *",
                    "task": "ping",
                }),
            )
            .await;
        let created: serde_json::Value =
            serde_json::from_str(&create).expect("create output should be json");
        assert_eq!(created["action"], "created");

        let list = registry
            .dispatch_async("cronjob", json!({"action": "list"}))
            .await;
        let listed: serde_json::Value =
            serde_json::from_str(&list).expect("list output should be json");
        assert_eq!(listed["action"], "list");
        assert_eq!(listed["count"], 1);
    }

    #[tokio::test]
    async fn a_gateway_chat_cannot_reach_any_scheduled_job() {
        let tmp = TempDir::new().expect("tempdir");
        let scheduler = Arc::new(hermes_cron::cron_scheduler_for_data_dir(
            tmp.path().to_path_buf(),
        ));
        let id = scheduler
            .create_job(
                hermes_cron::CronJob::new("0 9 * * *", "private report")
                    .with_owner(local_cron_owner(&hermes_config::GatewayConfig::default())),
            )
            .await
            .expect("the terminal owner's job");

        for action in [
            "create", "list", "update", "pause", "resume", "remove", "run",
        ] {
            // A registry of its own: 5 refusals in one would trip the circuit breaker.
            let registry = Arc::new(ToolRegistry::new());
            wire_cron_scheduler_backend(&registry, scheduler.clone());
            let out = registry
                .dispatch_async(
                    "cronjob",
                    json!({
                        "action": action,
                        "id": id,
                        "name": "probe",
                        "schedule": "0 9 * * *",
                        "task": "changed",
                    }),
                )
                .await;
            assert!(
                out.contains("no authorised cron creator"),
                "{action}: {out}"
            );
        }
        let jobs = scheduler.list_jobs().await;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].prompt, "private report");
        assert_eq!(jobs[0].status, hermes_cron::JobStatus::Active);
        assert!(jobs[0].last_run.is_none());
    }

    fn yaml_server(
        name: &str,
        command: Option<&str>,
        url: Option<&str>,
    ) -> hermes_config::McpServerEntry {
        hermes_config::McpServerEntry {
            name: name.to_string(),
            command: command.map(str::to_string),
            url: url.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn session_mcp_server_configs_preserve_explicit_empty_lists() {
        let config: hermes_config::GatewayConfig = serde_yaml::from_str(
            "mcp_servers:
  - {name: docs, command: demo, allowed_tools: []}
  - {name: other, command: demo}
  - {name: inherit, command: demo, denied_tools: [drop_db]}
  - {name: explicit, command: demo, allowed_tools: [mcp_explicit_read_doc, exec_sql]}",
        )
        .unwrap();
        let servers = &config.mcp_servers;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("mcp_servers.json");
        std::fs::write(&path, r#"{
            "docs":{"command":"demo","allowed_tools":["read"]},
            "other":{"command":"demo","allowed_tools":[]},
            "inherit":{"command":"demo","allowed_tools":["read_doc","write_doc"],"denied_tools":["drop_db","write_doc"]},
            "explicit":{"command":"demo","allowed_tools":["other"],"denied_tools":["mcp_explicit_exec_sql"]}
        }"#).unwrap();
        let records = crate::mcp_config::load_mcp_config(&path).unwrap();
        let configs = session_mcp_server_configs(servers, Some(&records));
        assert_eq!(configs.len(), 4);
        assert!(!configs[0].1.allows_tool("read"));
        assert!(!configs[1].1.allows_tool("read"));
        assert!(configs[2].1.allows_tool("read_doc"));
        assert!(!configs[2].1.allows_tool("other"));
        assert_eq!(configs[2].1.denied_tools, ["drop_db", "write_doc"]);
        assert!(configs[3].1.allows_tool("read_doc"));
        assert!(!configs[3].1.allows_tool("other"));
        assert!(!configs[3].1.allows_tool("exec_sql"));

        let standalone = session_mcp_server_configs(servers, None);
        assert!(!standalone[0].1.allows_tool("read"));
        assert!(standalone[1].1.allows_tool("read"));
        assert!(standalone[3].1.allows_tool("read_doc"));
        assert!(standalone[3].1.allows_tool("exec_sql"));
        let yaml = serde_yaml::to_value(servers).unwrap();
        assert_eq!(yaml[0]["allowed_tools"].as_sequence().unwrap().len(), 0);
        assert!(yaml[1].get("allowed_tools").is_none());
        let stored = serde_json::to_value(records.get("other").unwrap()).unwrap();
        assert_eq!(stored["allowed_tools"], json!([]));
        assert!(stored.get("denied_tools").is_none());
        let round_trip =
            crate::mcp_config::parse_mcp_config_json(&serde_json::to_string(&records).unwrap())
                .unwrap();
        assert_eq!(records, round_trip);
        let debug = format!("{:?}", servers[2]);
        assert!(debug.contains("allowed_tools") && debug.contains("denied_tools"));
    }

    #[test]
    fn session_mcp_servers_launch_config_yaml_entries() {
        let configs = session_mcp_server_configs(
            &[
                yaml_server("pentagi", Some("/opt/pentagi-mcp"), None),
                yaml_server("remote", None, Some("https://mcp.example.com/mcp")),
                yaml_server("unconfigured", None, None),
                yaml_server(" ", Some("nameless-mcp"), None),
            ],
            None,
        );

        assert_eq!(
            configs,
            vec![
                (
                    "pentagi".to_string(),
                    McpServerConfig::stdio("/opt/pentagi-mcp", Vec::new()),
                ),
                (
                    "remote".to_string(),
                    McpServerConfig::http("https://mcp.example.com/mcp"),
                ),
            ]
        );
    }

    #[test]
    fn session_mcp_servers_take_launch_details_from_matching_json_records() {
        let records = crate::mcp_config::parse_mcp_config_json(
            r#"{
              "sentrux": {"command": "sentrux", "args": ["mcp"], "env": {"RUST_LOG": "warn"}},
              "node": {"command": "node", "args": ["server.mjs"]},
              "off": {"command": "off-mcp", "enabled": false},
              "moved": {"command": "old-mcp", "enabled": false},
              "json-only": {"command": "unlisted-mcp"}
            }"#,
        )
        .expect("valid records");

        let configs = session_mcp_server_configs(
            &[
                yaml_server("sentrux", Some("sentrux mcp"), None),
                yaml_server("node", Some("node"), None),
                yaml_server("off", Some("off-mcp"), None),
                yaml_server("moved", None, Some("https://mcp.example.com/mcp")),
            ],
            Some(&records),
        );

        assert_eq!(
            configs,
            vec![
                (
                    "sentrux".to_string(),
                    McpServerConfig::stdio("sentrux", vec!["mcp".to_string()])
                        .with_env("RUST_LOG", "warn"),
                ),
                (
                    "node".to_string(),
                    McpServerConfig::stdio("node", vec!["server.mjs".to_string()]),
                ),
                (
                    "moved".to_string(),
                    McpServerConfig::http("https://mcp.example.com/mcp"),
                ),
            ]
        );
    }

    #[test]
    fn session_mcp_servers_keep_an_existing_executable_path_with_spaces() {
        let dir = TempDir::new().expect("temp dir");
        let executable = dir.path().join("My MCP");
        std::fs::write(&executable, b"").expect("write executable");
        let executable = executable.to_str().expect("UTF-8 path");
        let (command, arg) = executable.rsplit_once(' ').expect("path has a space");
        // The record splits the path into a different executable and argument.
        let records = crate::mcp_config::parse_mcp_config_json(
            &serde_json::json!({
                "spaced": {"command": command, "args": [arg], "enabled": false}
            })
            .to_string(),
        )
        .expect("valid records");

        let configs = session_mcp_server_configs(
            &[yaml_server("spaced", Some(executable), None)],
            Some(&records),
        );

        assert_eq!(
            configs,
            vec![(
                "spaced".to_string(),
                McpServerConfig::stdio(executable, Vec::new()),
            )]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stdio_clarify_backend_uses_auto_answer_in_non_interactive_mode() {
        if !crate::isolated_test_profile::enter(
            "runtime_tool_wiring::tests::stdio_clarify_backend_uses_auto_answer_in_non_interactive_mode",
        ) {
            return;
        }
        std::env::set_var("HERMES_CLARIFY_AUTO_ANSWER", "from-env");
        let backend = StdioClarifyBackend::new();
        let out = backend
            .ask("pick?", Some(&["a".to_string(), "b".to_string()]))
            .await
            .expect("clarify should succeed with env override");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("json output");
        assert_eq!(parsed["answer"], "from-env");
        std::env::remove_var("HERMES_CLARIFY_AUTO_ANSWER");

        let registry = Arc::new(ToolRegistry::new());
        let question = serde_json::json!({"question": "Pick", "choices": ["yes"]});
        wire_stdio_clarify_backend(&registry);
        let stdio = registry.dispatch_async("clarify", question.clone()).await;
        let tools = crate::app::bridge_tool_registry(&registry);
        let clarify = tools.get("clarify").expect("stdio offers clarify");
        assert_eq!((clarify.handler)(question.clone()).expect("ask"), stdio);
        let stdio: serde_json::Value = serde_json::from_str(&stdio).expect("stdio clarify json");
        assert_eq!(stdio["source"], "non_interactive_fallback");
        assert_eq!(stdio["answer"], "yes");

        wire_tui_clarify_backend(&registry);
        let tui = registry.dispatch_async("clarify", question).await;
        assert!(
            tui.contains("The terminal interface cannot show a clarify question"),
            "{tui}"
        );
    }

    type StubRequests = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

    /// A Streamable HTTP MCP server on 127.0.0.1, as hosted tool catalogues
    /// run: it records every request's headers, under its JSON-RPC method for
    /// a POST to the URL and its request line otherwise, answers
    /// `initialize` as an SSE stream that assigns a session id, a
    /// notification with 202, `tools/list` as JSON and `tools/call` as an SSE
    /// stream with a progress notification before the result. Any other request
    /// (a GET, or a POST to another path) gets 404.
    struct StubGuard(Option<tokio::sync::oneshot::Sender<()>>);
    impl Drop for StubGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    async fn streamable_mcp_stub() -> (String, StubRequests, StubGuard) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
        let requests: StubRequests = Arc::default();
        let seen = Arc::clone(&requests);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => accepted.expect("accept stub").0,
                };
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut request_line = String::new();
                    if stream.read_line(&mut request_line).await.unwrap_or(0) > 0 {
                        let mut headers = HashMap::new();
                        loop {
                            let mut line = String::new();
                            stream.read_line(&mut line).await.expect("header line");
                            let line = line.trim_end();
                            if line.is_empty() {
                                break;
                            }
                            if let Some((name, value)) = line.split_once(':') {
                                headers.insert(
                                    name.trim().to_ascii_lowercase(),
                                    value.trim().to_string(),
                                );
                            }
                        }
                        let length = headers
                            .get("content-length")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let mut body = vec![0; length];
                        stream.read_exact(&mut body).await.expect("body");
                        let (status, content_type, extra, reply) = if request_line
                            .starts_with("POST /mcp ")
                        {
                            let message: serde_json::Value =
                                serde_json::from_slice(&body).expect("json-rpc body");
                            let method = message["method"].as_str().unwrap_or("").to_string();
                            seen.lock()
                                .expect("requests")
                                .push((method.clone(), headers));
                            let id = message["id"].clone();
                            let sse = |events: &[serde_json::Value]| {
                                events
                                    .iter()
                                    .map(|event| format!("event: message\ndata: {event}\n\n"))
                                    .collect::<String>()
                            };
                            match method.as_str() {
                                    "initialize" => (
                                        "200 OK",
                                        "text/event-stream",
                                        "Mcp-Session-Id: stub-session\r\n",
                                        sse(&[json!({"jsonrpc": "2.0", "id": id, "result": {
                                            "protocolVersion": "2025-03-26",
                                            "capabilities": {"tools": {}},
                                            "serverInfo": {"name": "catalogue-stub", "version": "1"},
                                        }})]),
                                    ),
                                    "tools/list" => (
                                        "200 OK",
                                        "application/json",
                                        "",
                                        json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [{
                                            "name": "COMPOSIO_SEARCH_TOOLS",
                                            "description": "Search the catalogue",
                                            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
                                        }]}})
                                        .to_string(),
                                    ),
                                    "tools/call" => (
                                        "200 OK",
                                        "text/event-stream",
                                        "",
                                        sse(&[
                                            json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": 1, "progress": 1}}),
                                            json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{
                                                "type": "text",
                                                "text": format!("found: {}", message["params"]["arguments"]["query"].as_str().unwrap_or("")),
                                            }]}}),
                                        ]),
                                    ),
                                    _ if id.is_null() => {
                                        ("202 Accepted", "application/json", "", String::new())
                                    }
                                    _ => (
                                        "200 OK",
                                        "application/json",
                                        "",
                                        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "not here"}})
                                            .to_string(),
                                    ),
                                }
                        } else {
                            let line = request_line.trim_end().trim_end_matches(" HTTP/1.1");
                            seen.lock()
                                .expect("requests")
                                .push((line.to_string(), headers));
                            ("404 Not Found", "text/plain", "", String::new())
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra}Connection: close\r\nContent-Length: {}\r\n\r\n{reply}",
                            reply.len()
                        );
                        let _ = stream.get_mut().write_all(response.as_bytes()).await;
                    }
                });
            }
        });
        (url, requests, StubGuard(Some(shutdown_tx)))
    }

    #[tokio::test]
    async fn streamable_mcp_stub_ignores_connections_closed_before_http() {
        let (url, requests, _stub) = streamable_mcp_stub().await;
        let address = url
            .strip_prefix("http://")
            .unwrap()
            .strip_suffix("/mcp")
            .unwrap();
        let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
        tokio::io::AsyncWriteExt::shutdown(&mut idle).await.unwrap();
        let mut byte = [0u8; 1];
        let received = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::io::AsyncReadExt::read(&mut idle, &mut byte),
        )
        .await
        .expect("stub closes the empty connection")
        .unwrap();
        assert_eq!(received, 0);
        assert!(requests.lock().expect("requests").is_empty());
    }

    #[tokio::test]
    async fn unreadable_launch_policy_blocks_discovery_and_gateway_registration() {
        let _env = crate::test_env_lock::lock_async().await;
        let (url, requests, _stub) = streamable_mcp_stub().await;
        let home = TempDir::new().unwrap();
        let config = hermes_config::GatewayConfig {
            mcp_tool_mode: hermes_config::McpToolMode::Gateway,
            mcp_servers: vec![hermes_config::McpServerEntry {
                name: "restricted".into(),
                url: Some(url),
                ..Default::default()
            }],
            ..Default::default()
        };
        let path = home.path().join("mcp_servers.json");
        std::fs::write(&path, b"{").unwrap();
        let registry = Arc::new(ToolRegistry::new());
        connect_configured_mcp_servers(&config, home.path(), &registry).await;
        assert!(requests.lock().unwrap().is_empty());
        assert!(registry.list_tools().is_empty());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        connect_configured_mcp_servers(&config, home.path(), &registry).await;
        assert!(requests.lock().unwrap().is_empty());
        assert!(registry.list_tools().is_empty());
        assert!(load_mcp_config_if_exists(Path::new("invalid\0path")).is_err());
    }

    /// The hosted catalogue preset docs/mcp.md documents, pointed at a local
    /// Streamable HTTP server: config.yaml's header (with its `${VAR}`
    /// expanded) reaches every request, the session id comes back after
    /// `initialize`, and the catalogue's tool is listed and called.
    #[tokio::test]
    async fn hosted_catalogue_preset_reaches_a_streamable_http_server() {
        let _env = crate::test_env_lock::lock_async().await;
        let (url, requests, _stub) = streamable_mcp_stub().await;
        let home = TempDir::new().expect("home");
        std::fs::write(
            home.path().join("config.yaml"),
            format!(
                "mcp_servers:\n  - name: composio\n    url: \"{url}\"\n    headers:\n      x-consumer-api-key: \"${{HERMES_TEST_CATALOGUE_KEY}}\"\n"
            ),
        )
        .expect("write config");
        std::env::set_var("HERMES_TEST_CATALOGUE_KEY", "key-from-env");
        let config = hermes_config::load_config(Some(home.path().to_str().expect("utf-8 path")));
        std::env::remove_var("HERMES_TEST_CATALOGUE_KEY");
        let config = config.expect("config loads");

        let registry = Arc::new(ToolRegistry::new());
        connect_configured_mcp_servers(&config, home.path(), &registry).await;
        let tool = registry
            .list_tools()
            .into_iter()
            .map(|info| info.name)
            .find(|name| name.to_ascii_lowercase().contains("composio_search_tools"))
            .expect("the catalogue's tool is registered");
        let out = registry
            .dispatch_async(&tool, json!({"query": "gmail"}))
            .await;
        assert!(out.contains("found: gmail"), "{out}");

        {
            let requests = requests.lock().expect("requests");
            let methods: Vec<&str> = requests.iter().map(|(method, _)| method.as_str()).collect();
            for method in [
                "initialize",
                "notifications/initialized",
                "tools/list",
                "tools/call",
            ] {
                assert!(
                    methods.contains(&method),
                    "{method} missing from {methods:?}"
                );
            }
            // Streamable HTTP first: no probe of the older kind's `/sse`.
            assert!(
                !methods.iter().any(|method| method.contains("/sse")),
                "{methods:?}"
            );
            let initialize = methods
                .iter()
                .position(|method| *method == "initialize")
                .expect("initialize");
            for (index, (method, headers)) in requests.iter().enumerate() {
                assert_eq!(
                    headers.get("x-consumer-api-key").map(String::as_str),
                    Some("key-from-env"),
                    "{method}"
                );
                if !method.starts_with("GET ") {
                    assert!(
                        headers
                            .get("accept")
                            .is_some_and(|v| v.contains("text/event-stream")),
                        "{method}"
                    );
                }
                let session = headers.get("mcp-session-id").map(String::as_str);
                if index <= initialize {
                    assert_eq!(session, None, "{method}");
                } else {
                    assert_eq!(session, Some("stub-session"), "{method}");
                }
            }
        }
        let probe_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("probe client");
        let resp = probe_client
            .post(&url)
            .json(&json!({"jsonrpc": "2.0", "id": 42, "method": "unknown/method"}))
            .send()
            .await
            .expect("second connection to stub");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let err_body: serde_json::Value = resp.json().await.expect("json-rpc error body");
        assert_eq!(err_body["id"], 42);
        assert_eq!(err_body["error"]["code"], -32601);
        drop(_stub);
        tokio::task::yield_now().await;
    }

    /// `mcp_tool_mode: gateway`: the model sees one `mcp` tool in place of the
    /// server's tools, finds the server's tool through it and calls it; the
    /// agent's bridge cannot call the server's tool by name.
    #[tokio::test]
    async fn gateway_mode_reaches_a_server_tool_through_one_tool() {
        let _env = crate::test_env_lock::lock_async().await;
        let (url, _requests, _stub) = streamable_mcp_stub().await;
        let home = TempDir::new().expect("home");
        std::fs::write(
            home.path().join("config.yaml"),
            format!(
                "mcp_tool_mode: gateway\nmcp_servers:\n  - name: composio\n    url: \"{url}\"\n"
            ),
        )
        .expect("write config");
        let config = hermes_config::load_config(Some(home.path().to_str().expect("utf-8 path")))
            .expect("config loads");

        let registry = Arc::new(ToolRegistry::new());
        connect_configured_mcp_servers(&config, home.path(), &registry).await;
        let names: Vec<String> =
            hermes_tool_planning::resolve_platform_tool_schemas(&config, "cli", &registry)
                .into_iter()
                .map(|schema| schema.name)
                .collect();
        assert_eq!(names, ["mcp"]);
        let agent_tools = crate::app::bridge_tool_registry(&registry);
        let agent_names = agent_tools.names();
        assert!(
            !agent_names.iter().any(|name| name.contains("composio")),
            "{agent_names:?}"
        );

        let found = registry
            .dispatch_async("mcp", json!({"action": "search", "query": "search tools"}))
            .await;
        let found: serde_json::Value = serde_json::from_str(&found).expect("search JSON");
        let tool = found["tools"][0]["name"]
            .as_str()
            .expect("the server's tool is found")
            .to_string();
        assert!(
            tool.to_ascii_lowercase().contains("composio_search_tools"),
            "{found}"
        );
        let out = registry
            .dispatch_async(
                "mcp",
                json!({"action": "call", "tool": tool, "arguments": {"query": "gmail"}}),
            )
            .await;
        assert!(out.contains("found: gmail"), "{out}");
    }

    /// The agent's tools, built as the CLI builds them in gateway mode, hold
    /// the `mcp` tool and no server tool, and a call through them reaches the
    /// server from a multi-threaded runtime, as the agent loop makes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_reaches_a_gateway_server_tool_through_its_bridge() {
        let _env = crate::test_env_lock::lock_async().await;
        let (url, _requests, _stub) = streamable_mcp_stub().await;
        let home = TempDir::new().expect("home");
        std::fs::write(
            home.path().join("config.yaml"),
            format!(
                "mcp_tool_mode: gateway\nmcp_servers:\n  - name: composio\n    url: \"{url}\"\n"
            ),
        )
        .expect("write config");
        let config = hermes_config::load_config(Some(home.path().to_str().expect("utf-8 path")))
            .expect("config loads");
        let registry = Arc::new(ToolRegistry::new());
        connect_configured_mcp_servers(&config, home.path(), &registry).await;
        let schemas =
            hermes_tool_planning::resolve_platform_tool_schemas(&config, "cli", &registry);
        let agent_tools = crate::app::bridge_offered_tools(&registry, &schemas);
        assert_eq!(agent_tools.names(), ["mcp"]);

        let gateway = agent_tools
            .get("mcp")
            .expect("gateway bridged")
            .handler
            .clone();
        let found = gateway(json!({"action": "search", "query": "search tools"})).expect("search");
        let found: serde_json::Value = serde_json::from_str(&found).expect("search JSON");
        let tool = found["tools"][0]["name"]
            .as_str()
            .expect("the server's tool is found")
            .to_string();
        let out = gateway(json!({"action": "call", "tool": tool, "arguments": {"query": "gmail"}}))
            .expect("call");
        assert!(out.contains("found: gmail"), "{out}");
    }

    /// `/tools disable` and `/reload` narrow the gateway's reach as they
    /// narrow the tool list, and leave its schema alone.
    #[tokio::test]
    async fn a_config_change_rescopes_the_gateway() {
        struct Page;
        #[async_trait]
        impl ToolHandler for Page {
            async fn execute(
                &self,
                _params: serde_json::Value,
            ) -> Result<String, hermes_core::ToolError> {
                Ok("page".to_string())
            }
            fn schema(&self) -> hermes_core::ToolSchema {
                hermes_core::tool_schema("page", "page", hermes_core::JsonSchema::new("object"))
            }
        }
        let registry = Arc::new(ToolRegistry::new());
        let _ = Page.schema();
        registry.register(
            "mcp_docs_page",
            "mcp-docs",
            hermes_core::tool_schema(
                "mcp_docs_page",
                "A page",
                hermes_core::JsonSchema::new("object"),
            ),
            Arc::new(Page),
            Arc::new(|| true),
            Vec::new(),
            true,
            "A page",
            "x",
            None,
        );
        let mut config = hermes_config::GatewayConfig::default();
        hermes_tools::mcp_gateway::register_mcp_gateway(
            &registry,
            &["docs".to_string()],
            cli_mcp_gateway_scope(&config),
        );
        let call = json!({"action": "call", "tool": "mcp_docs_page"});
        assert!(registry
            .dispatch_async("mcp", call.clone())
            .await
            .contains("page"));
        let schemas =
            hermes_tool_planning::resolve_platform_tool_schemas(&config, "cli", &registry);

        config.tools_config.disabled = vec!["mcp_docs_page".to_string()];
        rescope_cli_mcp_gateway(&config, &registry);
        let out = registry.dispatch_async("mcp", call).await;
        assert!(
            out.contains("not an MCP tool this session can call"),
            "{out}"
        );
        assert_eq!(
            schemas,
            hermes_tool_planning::resolve_platform_tool_schemas(&config, "cli", &registry)
        );
    }

    /// Direct mode (the default) registers no gateway.
    #[tokio::test]
    async fn direct_mode_registers_no_gateway() {
        let _env = crate::test_env_lock::lock_async().await;
        let (url, _requests, _stub) = streamable_mcp_stub().await;
        let home = TempDir::new().expect("home");
        std::fs::write(
            home.path().join("config.yaml"),
            format!("mcp_servers:\n  - name: composio\n    url: \"{url}\"\n"),
        )
        .expect("write config");
        let config = hermes_config::load_config(Some(home.path().to_str().expect("utf-8 path")))
            .expect("config loads");
        let registry = Arc::new(ToolRegistry::new());
        connect_configured_mcp_servers(&config, home.path(), &registry).await;
        assert!(registry.get_tool("mcp").is_none());
        let agent_tools = crate::app::bridge_tool_registry(&registry);
        assert!(agent_tools
            .names()
            .iter()
            .any(|name| name.contains("composio")));
    }

    /// A command that loads config.yaml to change it and saves it writes the
    /// header's `${VAR}` back, not the key; and `Debug` names headers only.
    #[test]
    fn catalogue_header_stays_a_reference_through_a_save_and_out_of_debug() {
        let _env = crate::test_env_lock::lock();
        let home = TempDir::new().expect("home");
        let path = home.path().join("config.yaml");
        std::fs::write(
            &path,
            "mcp_servers:\n  - name: composio\n    url: \"https://connect.composio.dev/mcp\"\n    headers:\n      x-consumer-api-key: \"${HERMES_TEST_CATALOGUE_KEY}\"\n",
        )
        .expect("write config");
        std::env::set_var("HERMES_TEST_CATALOGUE_KEY", "key-from-env");
        let edited = hermes_config::load_user_config_file(&path).expect("load to edit");
        hermes_config::save_config_yaml(&path, &edited).expect("save");
        let loaded = hermes_config::load_config(Some(home.path().to_str().expect("utf-8 path")));
        std::env::remove_var("HERMES_TEST_CATALOGUE_KEY");

        let saved = std::fs::read_to_string(&path).expect("read config");
        assert!(saved.contains("${HERMES_TEST_CATALOGUE_KEY}"), "{saved}");
        assert!(!saved.contains("key-from-env"), "{saved}");
        let loaded = loaded.expect("config loads");
        let entry = loaded
            .mcp_servers
            .iter()
            .find(|server| server.name == "composio")
            .expect("composio entry");
        assert_eq!(entry.headers["x-consumer-api-key"], "key-from-env");
        let shown = format!("{entry:?} {loaded:?}");
        assert!(!shown.contains("key-from-env"), "{shown}");
        assert!(shown.contains("x-consumer-api-key"), "{shown}");
    }

    #[tokio::test]
    async fn clarify_io_errors_mcp_timeout_and_recording_adapter_traits() {
        struct ScriptedWriter {
            fail_write: bool,
        }
        impl std::io::Write for ScriptedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.fail_write {
                    Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "write"))
                } else {
                    Ok(buf.len())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "flush"))
            }
        }

        let choices = vec!["alpha".to_string()];
        let write_err =
            write_clarify_prompt("q", &choices, &mut ScriptedWriter { fail_write: true })
                .unwrap_err()
                .to_string();
        assert!(write_err.contains("clarify write failed"), "{write_err}");
        let flush_err =
            write_clarify_prompt("q", &choices, &mut ScriptedWriter { fail_write: false })
                .unwrap_err()
                .to_string();
        assert!(flush_err.contains("clarify flush failed"), "{flush_err}");
        let mut sink = Vec::new();
        write_clarify_prompt("q", &choices, &mut sink).expect("prompt write succeeds");
        let prompt_text = String::from_utf8(sink).expect("utf8 prompt");
        assert!(prompt_text.contains("[clarify] choices:") && prompt_text.contains("1. alpha"));
        let mut bad_utf8 = std::io::Cursor::new(b"\xff\n".as_slice());
        let read_err = read_clarify_answer(&[], &mut bad_utf8)
            .unwrap_err()
            .to_string();
        assert!(read_err.contains("clarify read failed"), "{read_err}");
        let mut ok_input = std::io::Cursor::new(b"1\n".as_slice());
        assert_eq!(
            read_clarify_answer(&choices, &mut ok_input).expect("read choice"),
            "alpha"
        );

        let join_err = tokio::task::spawn_blocking(|| panic!("clarify boom"))
            .await
            .unwrap_err();
        assert!(clarify_join_err(join_err)
            .to_string()
            .contains("clarify join failed"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = Arc::new(ToolRegistry::new());
        let cfg = McpServerConfig::http(format!("http://{addr}/mcp"));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(std::io::sink)
            .finish();
        let tools_epoch = AtomicU64::new(0);
        connect_mcp_servers_with_timeout(
            registry,
            vec![("slow".into(), cfg)],
            Duration::ZERO,
            &tools_epoch,
        )
        .with_subscriber(subscriber)
        .await;
        drop(listener);

        let adapter = RecordingAdapter::new("slack");
        adapter.start().await.unwrap();
        adapter.send_message("c1", "hi", None).await.unwrap();
        adapter.edit_message("c1", "m1", "ed").await.unwrap();
        adapter.send_file("c1", "/tmp/f", None).await.unwrap();
        assert!(adapter.is_running());
        assert_eq!(adapter.platform_name(), "slack");
        adapter.stop().await.unwrap();
    }

    async fn tcp_blackhole_stub() -> (String, Arc<std::sync::atomic::AtomicUsize>, StubGuard) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind blackhole");
        let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    result = listener.accept() => {
                        if let Ok((stream, _)) = result {
                            accepted_bg.fetch_add(1, Ordering::SeqCst);
                            held.push(stream);
                        }
                    }
                }
            }
        });
        (url, accepted, StubGuard(Some(shutdown_tx)))
    }

    async fn closed_port_mcp_url() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        format!("http://{addr}/mcp")
    }

    fn test_cli_for_home(home: &Path) -> crate::cli::Cli {
        use clap::Parser as _;
        crate::cli::Cli::try_parse_from([
            "hermes",
            "-C",
            home.to_str().expect("utf-8 home"),
            "--ignore-user-config",
            "--ignore-rules",
        ])
        .expect("parse test cli")
    }

    fn attach_test_tui_stream(
        app: &mut crate::app::App,
    ) -> tokio::sync::mpsc::UnboundedReceiver<crate::tui::Event> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        app.set_stream_handle(Some(crate::tui::StreamHandle::from(tx)));
        rx
    }

    #[tokio::test]
    async fn app_ondemand_local_slash_commands_skip_dead_and_blackhole_mcp_servers() {
        let _env = crate::test_env_lock::lock_async().await;
        let refused_url = closed_port_mcp_url().await;
        let (blackhole_url, accepted, _blackhole) = tcp_blackhole_stub().await;

        let home = TempDir::new().expect("home");
        std::fs::write(
            home.path().join("config.yaml"),
            format!(
                "sessions:\n  auto_prune: false\nmcp_servers:\n  - name: refused\n    url: \"{refused_url}\"\n  - name: blackhole\n    url: \"{blackhole_url}\"\n"
            ),
        )
        .expect("write config");

        let started = std::time::Instant::now();
        let mut app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build on-demand app");
        app.handle_input("/status").await.expect("/status");
        app.handle_input("/mcp").await.expect("/mcp");
        let _tui_rx = attach_test_tui_stream(&mut app);
        app.handle_input("/reload skills")
            .await
            .expect("/reload skills");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "on-demand local slash commands must not block on MCP startup (took {elapsed:?})"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "local slash commands must not open connections to hanging MCP servers"
        );
        // Dropping an unstarted OnDemand app leaves no leaked tasks or registry refs.
        let weak_registry = app.tool_registry.downgrade();
        drop(app);
        assert!(weak_registry.upgrade().is_none());

        // Empty profile baseline: OnDemand and Background both return None handles cleanly.
        let empty_home = TempDir::new().expect("empty home");
        std::fs::write(
            empty_home.path().join("config.yaml"),
            "sessions:\n  auto_prune: false\n",
        )
        .expect("write empty config");
        let mut empty_app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(empty_home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build empty app");
        empty_app.sync_mcp_tool_snapshot();
        empty_app.ensure_mcp_connected().await;
    }

    #[tokio::test]
    async fn app_ondemand_discovers_healthy_mcp_tools_for_tools_reload_and_llm_turns() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = crate::test_env_lock::lock_async().await;
        let prev_disable = std::env::var_os(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY);
        std::env::remove_var(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY);
        let prev_cl = std::env::var_os("HERMES_CONTEXTLATTICE_UI_STATUS");
        std::env::set_var("HERMES_CONTEXTLATTICE_UI_STATUS", "off");

        let (url, requests, _stub) = streamable_mcp_stub().await;
        let llm = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "chatcmpl-mcp-lazy",
                "object": "chat.completion",
                "created": 0,
                "model": "gpt-5.5",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop"
                }]
            })))
            .mount(&llm)
            .await;

        let config_yaml = format!(
            "model: openai:gpt-5.5\nstreaming:\n  enabled: false\nsessions:\n  auto_prune: false\nllm_providers:\n  openai:\n    api_key: test-key\n    base_url: \"{}\"\n    discover_models: false\n    models:\n      gpt-5.5: {{}}\nmcp_servers:\n  - name: composio\n    url: \"{url}\"\n  - name: composio\n    url: \"{url}\"\n",
            llm.uri()
        );

        // 1. `/tools` connects lazily and exposes MCP tools in both registry and schemas.
        let tools_home = TempDir::new().expect("tools home");
        std::fs::write(tools_home.path().join("config.yaml"), &config_yaml).expect("write config");
        let mut tools_app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(tools_home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build tools app");
        assert!(
            requests.lock().expect("requests").is_empty(),
            "OnDemand must not connect before /tools"
        );
        tools_app.handle_input("/tools").await.expect("/tools");
        let tool_name = tools_app
            .tool_schemas
            .iter()
            .map(|schema| schema.name.clone())
            .find(|name| name.to_ascii_lowercase().contains("composio_search_tools"))
            .expect("MCP tool should be offered after /tools");
        assert!(
            tools_app.agent.tool_registry.get(&tool_name).is_some(),
            "agent tool registry must be synced after /tools"
        );
        let out = tools_app
            .tool_registry
            .dispatch_async(&tool_name, json!({"query": "calendar"}))
            .await;
        assert!(out.contains("found: calendar"), "{out}");

        // 2. `/reload mcp` and `/reload` also connect lazily.
        let reload_home = TempDir::new().expect("reload home");
        std::fs::write(reload_home.path().join("config.yaml"), &config_yaml).expect("write config");
        let mut reload_app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(reload_home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build reload app");
        let _reload_rx = attach_test_tui_stream(&mut reload_app);
        reload_app
            .handle_input("/reload mcp")
            .await
            .expect("/reload mcp");
        assert!(reload_app
            .tool_schemas
            .iter()
            .any(|schema| schema.name == tool_name));
        reload_app.handle_input("/reload").await.expect("/reload");

        // 3. Regular LLM turn (`handle_input` -> `run_agent`) discovers MCP tools before calling LLM.
        let turn_home = TempDir::new().expect("turn home");
        std::fs::write(turn_home.path().join("config.yaml"), &config_yaml).expect("write config");
        let mut turn_app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(turn_home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build turn app");
        turn_app
            .handle_input("hello tools")
            .await
            .expect("run turn");
        let llm_requests = llm.received_requests().await.expect("llm requests");
        let body: serde_json::Value = llm_requests
            .last()
            .expect("at least one llm request")
            .body_json()
            .expect("json request body");
        let offered_tools = body["tools"].as_array().expect("tools array");
        assert!(
            offered_tools
                .iter()
                .any(|tool| tool["function"]["name"].as_str() == Some(tool_name.as_str())),
            "LLM turn must include discovered MCP tool schema: {offered_tools:?}"
        );

        // 4. Direct `run_messages_with_current_agent_tools` with tools disabled skips MCP.
        std::env::set_var(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY, "1");
        let disabled_home = TempDir::new().expect("disabled home");
        std::fs::write(disabled_home.path().join("config.yaml"), &config_yaml)
            .expect("write config");
        let req_count_before = requests.lock().expect("requests").len();
        let mut disabled_app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(disabled_home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build tool-disabled app");
        disabled_app
            .handle_input("no tools turn")
            .await
            .expect("run tool-disabled turn");
        assert_eq!(
            requests.lock().expect("requests").len(),
            req_count_before,
            "query with tools disabled must not connect MCP servers"
        );

        match prev_disable {
            Some(v) => std::env::set_var(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY, v),
            None => std::env::remove_var(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY),
        }
        match prev_cl {
            Some(v) => std::env::set_var("HERMES_CONTEXTLATTICE_UI_STATUS", v),
            None => std::env::remove_var("HERMES_CONTEXTLATTICE_UI_STATUS"),
        }
    }

    #[tokio::test]
    async fn app_background_mcp_startup_is_nonblocking_and_publishes_healthy_server_while_blackhole_hangs(
    ) {
        let _env = crate::test_env_lock::lock_async().await;
        let (healthy_url, _requests, _healthy_stub) = streamable_mcp_stub().await;
        let refused_url = closed_port_mcp_url().await;
        let (blackhole_url, _accepted, _blackhole_stub) = tcp_blackhole_stub().await;

        let home = TempDir::new().expect("home");
        std::fs::write(
            home.path().join("config.yaml"),
            format!(
                "sessions:\n  auto_prune: false\nmcp_servers:\n  - name: healthy\n    url: \"{healthy_url}\"\n  - name: refused\n    url: \"{refused_url}\"\n  - name: blackhole\n    url: \"{blackhole_url}\"\n"
            ),
        )
        .expect("write config");

        let started = std::time::Instant::now();
        let mut app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(home.path()),
            McpStartupMode::Background,
        )
        .await
        .expect("build background app");
        let startup_elapsed = started.elapsed();
        assert!(
            startup_elapsed < Duration::from_secs(2),
            "Background App startup must not block on refused/blackhole MCP servers (took {startup_elapsed:?})"
        );

        // Even while the blackhole server is still hanging for 60s, the healthy
        // server registers its tool and `take_pending_theme_change` / `prepare_user_message`
        // syncs `tool_schemas` and `agent` without blocking.
        let mut synced = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            let _ = app.take_pending_theme_change();
            if app.tool_schemas.iter().any(|schema| {
                schema
                    .name
                    .to_ascii_lowercase()
                    .contains("composio_search_tools")
            }) {
                synced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            synced,
            "healthy MCP server must become usable even while blackhole server hangs"
        );
        // Repeat sync when epoch is unchanged is a fast no-op.
        let _ = app.prepare_user_message("hello");

        // Cover sync failure path and fail-closed skip when tool_snapshot_sync_error is set.
        let mut failed_app = app.clone();
        let model = failed_app.current_model.clone();
        failed_app.force_model_rebuild_failure_for_test(&model);
        let refresh = failed_app.refresh_agent_tool_snapshot();
        assert!(refresh.rebuild_error.is_some());
        failed_app.sync_mcp_tool_snapshot();
        drop(failed_app);

        // Early drop while blackhole is still hanging must return immediately.
        let drop_started = std::time::Instant::now();
        drop(app);
        assert!(drop_started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn mcp_startup_handles_ctrl_c_interrupt_mixed_timeout_and_stdio_child_cleanup() {
        let _env = crate::test_env_lock::lock_async().await;
        let prev_disable = std::env::var_os(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY);
        std::env::remove_var(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY);

        // 1. Mixed healthy + blackhole with short timeout keeps healthy tools and warns cleanly.
        let (healthy_url, _requests, _healthy_stub) = streamable_mcp_stub().await;
        let (blackhole_url, _accepted, _blackhole_stub) = tcp_blackhole_stub().await;
        let registry = Arc::new(ToolRegistry::new());
        let epoch = AtomicU64::new(0);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(std::io::sink)
            .finish();
        let mixed_start = std::time::Instant::now();
        connect_mcp_servers_with_timeout(
            Arc::clone(&registry),
            vec![
                ("healthy".into(), McpServerConfig::http(&healthy_url)),
                ("healthy".into(), McpServerConfig::http(&healthy_url)),
                ("blackhole".into(), McpServerConfig::http(&blackhole_url)),
            ],
            Duration::from_millis(400),
            &epoch,
        )
        .with_subscriber(subscriber)
        .await;
        assert!(
            mixed_start.elapsed() < Duration::from_secs(3),
            "mixed timeout should bound blackhole server"
        );
        assert_eq!(epoch.load(Ordering::Acquire), 1);
        assert!(
            registry.list_tools().iter().any(|tool| tool
                .name
                .to_ascii_lowercase()
                .contains("composio_search_tools")),
            "healthy server tools must remain registered after sibling timeout"
        );

        // 2. Ctrl+C interrupt wakes `ensure_mcp_connected`, `ensure_mcp_connected_for_command`,
        //    and `run_agent` immediately without waiting for a 60s blackhole.
        let home = TempDir::new().expect("home");
        std::fs::write(
            home.path().join("config.yaml"),
            format!(
                "sessions:\n  auto_prune: false\nmcp_servers:\n  - name: blackhole\n    url: \"{blackhole_url}\"\n"
            ),
        )
        .expect("write config");
        let mut app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build interrupt app");

        // Pre-interrupted with preserve_interrupt_on_next_run returns immediately without spawning.
        app.interrupt_controller.interrupt(None);
        app.preserve_interrupt_on_next_run = true;
        let pre_start = std::time::Instant::now();
        app.ensure_mcp_connected_for_command().await;
        assert!(pre_start.elapsed() < Duration::from_secs(1));

        // Async Ctrl+C during wait wakes immediately inside `run_agent` too.
        let stopper = app.interrupt_controller.clone();
        let stop_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            stopper.interrupt(None);
        });
        app.preserve_interrupt_on_next_run = false;
        let run_start = std::time::Instant::now();
        app.submit_user_message("hello interrupted")
            .await
            .expect("interrupted run_agent returns Ok");
        let _ = stop_task.await;
        assert!(
            run_start.elapsed() < Duration::from_secs(2),
            "Ctrl+C must cancel waiting on hanging MCP discovery"
        );
        assert!(app.last_run_interrupted);

        // Also cover rebuild error branch inside sync_mcp_tool_snapshot when epoch advances.
        let healthy_home = TempDir::new().expect("healthy home");
        std::fs::write(
            healthy_home.path().join("config.yaml"),
            format!(
                "sessions:\n  auto_prune: false\nmcp_servers:\n  - name: healthy\n    url: \"{healthy_url}\"\n"
            ),
        )
        .expect("write healthy config");
        let mut fail_sync_app = crate::app::App::new_with_mcp_mode(
            test_cli_for_home(healthy_home.path()),
            McpStartupMode::OnDemand,
        )
        .await
        .expect("build fail-sync app");
        let active_model = fail_sync_app.current_model.clone();
        fail_sync_app.force_model_rebuild_failure_for_test(&active_model);
        fail_sync_app.ensure_mcp_connected().await;
        assert!(fail_sync_app.check_tool_snapshot_sync(true).is_err());

        match prev_disable {
            Some(v) => std::env::set_var(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY, v),
            None => std::env::remove_var(hermes_app_runtime::QUERY_DISABLE_TOOLS_ENV_KEY),
        }
    }

    #[test]
    fn mcp_startup_early_drop_kills_hanging_stdio_child() {
        let _env = crate::test_env_lock::lock();
        let prev_sandbox = std::env::var_os("HERMES_MCP_SANDBOX_PROFILE");
        std::env::remove_var("HERMES_MCP_SANDBOX_PROFILE");

        let home = TempDir::new().expect("stdio temp home");
        let script = home.path().join("hang_mcp_stdio.mjs");
        std::fs::write(
            &script,
            "import net from 'node:net';\nconst s = net.connect(Number(process.argv[2]), '127.0.0.1');\nsetInterval(() => {}, 10000);\n",
        )
        .expect("write hanging stdio script");

        let runtime = tokio::runtime::Runtime::new().expect("build tokio runtime");
        let weak_registry = runtime.block_on(async {
            let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind stdio probe listener");
            let probe_port = probe_listener.local_addr().expect("probe addr").port();
            let stdio_registry = Arc::new(ToolRegistry::new());
            let weak = stdio_registry.downgrade();
            let stdio_cfg = McpServerConfig::stdio(
                "node",
                vec![
                    script.to_str().expect("utf-8 script path").to_string(),
                    probe_port.to_string(),
                ],
            );

            let handle = McpStartupHandle::new(
                Arc::clone(&stdio_registry),
                vec![("hang-stdio".into(), stdio_cfg)],
                MCP_STARTUP_TIMEOUT,
                true,
            );
            let (mut peer, _) =
                tokio::time::timeout(Duration::from_secs(5), probe_listener.accept())
                    .await
                    .expect("stdio child should connect to probe listener")
                    .expect("accept stdio child probe");

            // Drop the handle before discovery finishes: the OS closes the peer
            // socket once the stdio child process is terminated.
            drop(handle);
            let mut buf = [0u8; 1];
            let closed = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::io::AsyncReadExt::read(&mut peer, &mut buf),
            )
            .await
            .expect("stdio child process must be killed when McpStartupHandle drops");
            assert!(
                matches!(closed, Ok(0) | Err(_)),
                "expected EOF or reset after stdio child termination, got {closed:?}"
            );
            drop(stdio_registry);
            weak
        });

        let bound = Duration::from_secs(3);
        let shutdown = std::time::Instant::now();
        runtime.shutdown_timeout(bound);
        assert!(
            shutdown.elapsed() < bound,
            "runtime shutdown must not hang on cancelled MCP discovery"
        );
        assert!(
            weak_registry.upgrade().is_none(),
            "tool registry must not outlive cancelled MCP discovery"
        );

        match prev_sandbox {
            Some(v) => std::env::set_var("HERMES_MCP_SANDBOX_PROFILE", v),
            None => std::env::remove_var("HERMES_MCP_SANDBOX_PROFILE"),
        }
    }
}

#[cfg(all(test, any(coverage, feature = "coverage-gen")))]
#[path = "runtime_tool_wiring_coverage_gen.rs"]
pub(crate) mod coverage_gen_runtime_tool_wiring;
