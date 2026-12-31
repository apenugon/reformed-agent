// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Shared loopback HTTP MCP server harness for parallel tool-call integration tests.

#![allow(dead_code)]

mod modern;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hermes_mcp::{McpManager, McpServerConfig};
use hermes_tools::{ToolExecutionOutcome, ToolRegistry};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

#[derive(Default)]
pub struct ServerStats {
    pub in_flight: AtomicUsize,
    pub max_in_flight: AtomicUsize,
    pub tool_calls: AtomicUsize,
    pub initialize_count: AtomicUsize,
    pub discover_count: AtomicUsize,
    pub reject_connects: AtomicBool,
    pub always_404_calls: AtomicBool,
    pub drop_next_calls: AtomicUsize,
    pub active_session: AtomicUsize,
}

impl ServerStats {
    pub fn enter_call(&self) {
        self.tool_calls.fetch_add(1, Ordering::SeqCst);
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let mut prev = self.max_in_flight.load(Ordering::SeqCst);
        while cur > prev {
            match self.max_in_flight.compare_exchange_weak(
                prev,
                cur,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    pub fn leave_call(&self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn reset_concurrency(&self) {
        self.max_in_flight.store(0, Ordering::SeqCst);
        self.tool_calls.store(0, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy)]
pub enum ServerKind {
    Streamable {
        use_sessions: bool,
        sse_tool_replies: bool,
    },
    Modern {
        sse_tool_replies: bool,
    },
}

#[derive(Clone, Copy)]
pub(super) struct ServerConfig {
    pub(super) kind: ServerKind,
    pub(super) default_delay: Duration,
}

pub struct ParsedRequest {
    pub head: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

pub async fn read_http_request(stream: &mut TcpStream) -> Option<ParsedRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut headers = HashMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).into_owned();
    Some(ParsedRequest {
        head,
        headers,
        body,
    })
}

pub async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra: Option<(&str, &str)>,
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some((name, value)) = extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

pub(super) async fn write_json_ok(
    stream: &mut TcpStream,
    extra: Option<(&str, &str)>,
    reply: &Value,
) -> bool {
    let body = serde_json::to_vec(reply).unwrap();
    write_http_response(stream, "200 OK", "application/json", extra, &body)
        .await
        .is_ok()
}

pub(super) fn should_drop_call(stats: &ServerStats) -> bool {
    let mut remaining = stats.drop_next_calls.load(Ordering::SeqCst);
    while remaining > 0 {
        match stats.drop_next_calls.compare_exchange_weak(
            remaining,
            remaining - 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return true,
            Err(actual) => remaining = actual,
        }
    }
    false
}

pub(super) async fn sleep_call_delay(args: &Value, default_delay: Duration) {
    let delay = args
        .get("delay_ms")
        .and_then(Value::as_u64)
        .map(Duration::from_millis)
        .unwrap_or(default_delay);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

pub(super) async fn write_tool_reply(
    stream: &mut TcpStream,
    sse_replies: bool,
    reply: &Value,
) -> bool {
    if sse_replies {
        let sse = format!(
            ": progress\r\n\r\ndata: {}\r\n\r\n",
            serde_json::to_string(reply).unwrap()
        );
        return write_http_response(stream, "200 OK", "text/event-stream", None, sse.as_bytes())
            .await
            .is_ok();
    }
    write_json_ok(stream, None, reply).await
}

async fn handle_streamable_initialize(
    stream: &mut TcpStream,
    stats: &ServerStats,
    id: Value,
    use_sessions: bool,
) -> bool {
    if stats.reject_connects.load(Ordering::SeqCst) {
        let _ = write_http_response(
            stream,
            "503 Service Unavailable",
            "text/plain",
            None,
            b"down",
        )
        .await;
        return false;
    }
    let init_num = stats.initialize_count.fetch_add(1, Ordering::SeqCst) + 1;
    let sid = format!("sess-{init_num}");
    if use_sessions {
        stats.active_session.store(init_num, Ordering::SeqCst);
    }
    let reply = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "parallel-stub", "version": "1.0"}
        }
    });
    let extra = use_sessions.then_some(("Mcp-Session-Id", sid.as_str()));
    write_json_ok(stream, extra, &reply).await
}

fn session_matches(stats: &ServerStats, req: &ParsedRequest) -> bool {
    let active = stats.active_session.load(Ordering::SeqCst);
    let expected = format!("sess-{active}");
    req.headers.get("mcp-session-id").map(String::as_str) == Some(expected.as_str())
}

async fn handle_streamable_tool_call(
    stream: &mut TcpStream,
    stats: &ServerStats,
    payload: &Value,
    sse_replies: bool,
    default_delay: Duration,
) -> bool {
    if stats.always_404_calls.load(Ordering::SeqCst) {
        let _ = write_http_response(stream, "404 Not Found", "text/plain", None, b"gone").await;
        return false;
    }
    if should_drop_call(stats) {
        tokio::time::sleep(Duration::from_millis(15)).await;
        return false;
    }
    stats.enter_call();
    let args = &payload["params"]["arguments"];
    sleep_call_delay(args, default_delay).await;
    let idx = args["i"].as_i64().unwrap_or(-1);
    stats.leave_call();
    let reply = json!({
        "jsonrpc": "2.0",
        "id": payload.get("id").cloned(),
        "result": {"content": [{"type": "text", "text": format!("done:{idx}")}]}
    });
    write_tool_reply(stream, sse_replies, &reply).await
}

fn streamable_tools_list_reply(id: Option<Value>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {"tools": [{
            "name": "slow_op",
            "description": "Delayed echo",
            "inputSchema": {
                "type": "object",
                "properties": {"i": {"type": "integer"}, "delay_ms": {"type": "integer"}},
                "required": ["i"]
            }
        }]}
    })
}

async fn handle_streamable_post(
    stream: &mut TcpStream,
    stats: &ServerStats,
    req: &ParsedRequest,
    cfg: ServerConfig,
) -> bool {
    let ServerKind::Streamable {
        use_sessions,
        sse_tool_replies,
    } = cfg.kind
    else {
        return false;
    };
    let Ok(payload) = serde_json::from_str::<Value>(&req.body) else {
        return false;
    };
    let method = payload["method"].as_str().unwrap_or_default();
    if method == "notifications/initialized" {
        return write_http_response(stream, "202 Accepted", "text/plain", None, b"")
            .await
            .is_ok();
    }
    if method == "initialize" {
        let id = payload.get("id").cloned().unwrap_or(Value::Null);
        return handle_streamable_initialize(stream, stats, id, use_sessions).await;
    }
    if use_sessions && !session_matches(stats, req) {
        let _ = write_http_response(stream, "404 Not Found", "text/plain", None, b"expired").await;
        return false;
    }
    match method {
        "tools/list" => {
            write_json_ok(
                stream,
                None,
                &streamable_tools_list_reply(payload.get("id").cloned()),
            )
            .await
        }
        "tools/call" => {
            handle_streamable_tool_call(
                stream,
                stats,
                &payload,
                sse_tool_replies,
                cfg.default_delay,
            )
            .await
        }
        _ => {
            write_json_ok(
                stream,
                None,
                &json!({"jsonrpc": "2.0", "id": payload.get("id"), "result": {}}),
            )
            .await
        }
    }
}

async fn handle_streamable_request(
    stream: &mut TcpStream,
    stats: &ServerStats,
    req: &ParsedRequest,
    cfg: ServerConfig,
) -> bool {
    if req.head.starts_with("GET ") {
        if stats.reject_connects.load(Ordering::SeqCst) {
            let _ = write_http_response(
                stream,
                "503 Service Unavailable",
                "text/plain",
                None,
                b"down",
            )
            .await;
            return false;
        }
        return write_http_response(stream, "200 OK", "application/json", None, b"{}")
            .await
            .is_ok();
    }
    handle_streamable_post(stream, stats, req, cfg).await
}

pub struct StubServer {
    pub url: String,
    pub stats: Arc<ServerStats>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn start_stub_server(kind: ServerKind, default_delay: Duration) -> StubServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let stats = Arc::new(ServerStats::default());
    let stats_clone = Arc::clone(&stats);
    let cfg = ServerConfig {
        kind,
        default_delay,
    };
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let stats = Arc::clone(&stats_clone);
            tokio::spawn(async move {
                while let Some(req) = read_http_request(&mut stream).await {
                    let keep_open = match cfg.kind {
                        ServerKind::Streamable { .. } => {
                            handle_streamable_request(&mut stream, &stats, &req, cfg).await
                        }
                        ServerKind::Modern { .. } => {
                            modern::handle_modern_request(&mut stream, &stats, &req, cfg).await
                        }
                    };
                    if !keep_open {
                        return;
                    }
                }
            });
        }
    });
    StubServer { url, stats, task }
}

pub fn assert_success_result(outcome: &ToolExecutionOutcome, expected: &str) {
    match outcome {
        ToolExecutionOutcome::Success(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .unwrap_or_else(|err| panic!("expected JSON envelope, got {raw:?}: {err}"));
            assert_eq!(parsed["result"], expected, "raw={raw}");
        }
        other => panic!("expected Success({expected:?}), got {other:?}"),
    }
}

pub async fn dispatch_burst(
    registry: &Arc<ToolRegistry>,
    tool_name: &str,
    args_list: Vec<Value>,
) -> Vec<(usize, ToolExecutionOutcome)> {
    let mut set = JoinSet::new();
    for (idx, args) in args_list.into_iter().enumerate() {
        let reg = Arc::clone(registry);
        let name = tool_name.to_string();
        set.spawn(async move { (idx, reg.dispatch_async_outcome(&name, args).await) });
    }
    let mut outcomes = Vec::new();
    while let Some(joined) = set.join_next().await {
        outcomes.push(joined.unwrap());
    }
    outcomes.sort_by_key(|(idx, _)| *idx);
    outcomes
}

pub async fn connect_manager(
    url: &str,
    name: &str,
    parallel: bool,
    modern_http: bool,
) -> (Arc<ToolRegistry>, McpManager) {
    let registry = Arc::new(ToolRegistry::new());
    let mut manager = McpManager::new(Arc::clone(&registry));
    let mut config = McpServerConfig::http(url).with_parallel_tool_calls(parallel);
    if modern_http {
        config.modern_http = Some(true);
    }
    manager.connect(name, config).await.unwrap();
    (registry, manager)
}
