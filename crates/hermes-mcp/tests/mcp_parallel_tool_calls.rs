// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Integration tests for parallel HTTP MCP `tools/call` execution when
//! `supports_parallel_tool_calls: true` is configured, covering normal
//! bursts, serialization controls, session expiry, mid-flight disconnects,
//! cancellation isolation, and modern HTTP scoped streams.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hermes_mcp::{McpManager, McpServerConfig};
use hermes_tools::{ToolExecutionOutcome, ToolRegistry};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

#[derive(Default)]
struct ServerStats {
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    tool_calls: AtomicUsize,
    initialize_count: AtomicUsize,
    discover_count: AtomicUsize,
    reject_connects: AtomicBool,
    always_404_calls: AtomicBool,
    drop_next_calls: AtomicUsize,
    active_session: AtomicUsize,
}

impl ServerStats {
    fn enter_call(&self) {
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

    fn leave_call(&self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    fn reset_concurrency(&self) {
        self.max_in_flight.store(0, Ordering::SeqCst);
        self.tool_calls.store(0, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy)]
enum ServerKind {
    Streamable {
        use_sessions: bool,
        sse_tool_replies: bool,
    },
    Modern {
        sse_tool_replies: bool,
    },
}

#[derive(Clone, Copy)]
struct ServerConfig {
    kind: ServerKind,
    default_delay: Duration,
}

struct ParsedRequest {
    head: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<ParsedRequest> {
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

async fn write_http_response(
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

async fn write_json_ok(stream: &mut TcpStream, extra: Option<(&str, &str)>, reply: &Value) -> bool {
    let body = serde_json::to_vec(reply).unwrap();
    write_http_response(stream, "200 OK", "application/json", extra, &body)
        .await
        .is_ok()
}

fn should_drop_call(stats: &ServerStats) -> bool {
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

async fn sleep_call_delay(args: &Value, default_delay: Duration) {
    let delay = args
        .get("delay_ms")
        .and_then(Value::as_u64)
        .map(Duration::from_millis)
        .unwrap_or(default_delay);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

async fn write_tool_reply(stream: &mut TcpStream, sse_replies: bool, reply: &Value) -> bool {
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

async fn handle_streamable_get(stream: &mut TcpStream, stats: &ServerStats) -> bool {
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
    write_http_response(stream, "200 OK", "application/json", None, b"{}")
        .await
        .is_ok()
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
            let reply = streamable_tools_list_reply(payload.get("id").cloned());
            write_json_ok(stream, None, &reply).await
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
            let reply = json!({"jsonrpc": "2.0", "id": payload.get("id"), "result": {}});
            write_json_ok(stream, None, &reply).await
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
        return handle_streamable_get(stream, stats).await;
    }
    handle_streamable_post(stream, stats, req, cfg).await
}

fn modern_tools_list_reply(id: Option<Value>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "resultType": "complete",
            "tools": [{
                "name": "slow_op",
                "description": "Delayed modern echo",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "i": {"type": "integer"},
                        "delay_ms": {"type": "integer"},
                        "region": {"type": "string", "x-mcp-header": "Region"}
                    },
                    "required": ["i"]
                }
            }]
        }
    })
}

async fn handle_modern_tool_call(
    stream: &mut TcpStream,
    stats: &ServerStats,
    req: &ParsedRequest,
    payload: &Value,
    cfg: ServerConfig,
) -> bool {
    let ServerKind::Modern { sse_tool_replies } = cfg.kind else {
        return false;
    };
    if should_drop_call(stats) {
        tokio::time::sleep(Duration::from_millis(15)).await;
        return false;
    }
    stats.enter_call();
    let args = &payload["params"]["arguments"];
    sleep_call_delay(args, cfg.default_delay).await;
    let idx = args["i"].as_i64().unwrap_or(-1);
    let region = req
        .headers
        .get("mcp-param-region")
        .map(String::as_str)
        .unwrap_or("none");
    stats.leave_call();
    let reply = json!({
        "jsonrpc": "2.0",
        "id": payload.get("id").cloned(),
        "result": {
            "resultType": "complete",
            "content": [{"type": "text", "text": format!("modern:{idx}:{region}")}]
        }
    });
    write_tool_reply(stream, sse_tool_replies, &reply).await
}

async fn handle_modern_request(
    stream: &mut TcpStream,
    stats: &ServerStats,
    req: &ParsedRequest,
    cfg: ServerConfig,
) -> bool {
    let Ok(payload) = serde_json::from_str::<Value>(&req.body) else {
        return false;
    };
    let id = payload.get("id").cloned();
    match payload["method"].as_str().unwrap_or_default() {
        "server/discover" => {
            stats.discover_count.fetch_add(1, Ordering::SeqCst);
            let reply = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "complete",
                    "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}}
                }
            });
            write_json_ok(stream, None, &reply).await
        }
        "tools/list" => write_json_ok(stream, None, &modern_tools_list_reply(id)).await,
        "tools/call" => handle_modern_tool_call(stream, stats, req, &payload, cfg).await,
        _ => false,
    }
}

struct StubServer {
    url: String,
    stats: Arc<ServerStats>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_stub_server(kind: ServerKind, default_delay: Duration) -> StubServer {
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
                            handle_modern_request(&mut stream, &stats, &req, cfg).await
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

fn assert_success_result(outcome: &ToolExecutionOutcome, expected: &str) {
    match outcome {
        ToolExecutionOutcome::Success(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .unwrap_or_else(|err| panic!("expected JSON envelope, got {raw:?}: {err}"));
            assert_eq!(parsed["result"], expected, "raw={raw}");
        }
        other => panic!("expected Success({expected:?}), got {other:?}"),
    }
}

async fn dispatch_burst(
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

async fn connect_manager(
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_false_remains_strictly_serialized_on_streamable_and_modern_http() {
    for (modern_http, kind) in [
        (
            false,
            ServerKind::Streamable {
                use_sessions: true,
                sse_tool_replies: false,
            },
        ),
        (
            true,
            ServerKind::Modern {
                sse_tool_replies: false,
            },
        ),
    ] {
        let server = start_stub_server(kind, Duration::from_millis(40)).await;
        let (registry, mut manager) = connect_manager(&server.url, "srv", false, modern_http).await;

        let single = registry
            .dispatch_async_outcome("mcp_srv_slow_op", json!({"i": 99}))
            .await;
        assert!(matches!(&single, ToolExecutionOutcome::Success(t) if t.contains("99")));
        server.stats.reset_concurrency();

        let started = Instant::now();
        let outcomes = dispatch_burst(
            &registry,
            "mcp_srv_slow_op",
            (0..5).map(|i| json!({"i": i})).collect(),
        )
        .await;
        assert_eq!(server.stats.max_in_flight.load(Ordering::SeqCst), 1);
        assert_eq!(server.stats.tool_calls.load(Ordering::SeqCst), 5);
        assert!(started.elapsed() >= Duration::from_millis(180));
        for (idx, outcome) in outcomes {
            assert!(
                matches!(outcome, ToolExecutionOutcome::Success(ref t) if t.contains(&idx.to_string()))
            );
        }
        manager.disconnect("srv").await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_burst_runs_10_and_20_concurrent_calls_on_streamable_http() {
    let server = start_stub_server(
        ServerKind::Streamable {
            use_sessions: true,
            sse_tool_replies: false,
        },
        Duration::from_millis(100),
    )
    .await;
    let (registry, mut manager) = connect_manager(&server.url, "srv", true, false).await;

    for count in [10usize, 20usize] {
        server.stats.reset_concurrency();
        let started = Instant::now();
        let outcomes = dispatch_burst(
            &registry,
            "mcp_srv_slow_op",
            (0..count).map(|i| json!({"i": i})).collect(),
        )
        .await;
        let elapsed = started.elapsed();
        let max_in_flight = server.stats.max_in_flight.load(Ordering::SeqCst);

        assert!(max_in_flight >= 10, "count={count}: got {max_in_flight}");
        assert_eq!(server.stats.tool_calls.load(Ordering::SeqCst), count);
        assert!(elapsed < Duration::from_millis(600), "got {elapsed:?}");
        for (idx, outcome) in outcomes {
            assert_success_result(&outcome, &format!("done:{idx}"));
        }
    }
    manager.disconnect("srv").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_modern_http_preserves_parameter_headers_and_scoped_sse_under_concurrency() {
    let server = start_stub_server(
        ServerKind::Modern {
            sse_tool_replies: true,
        },
        Duration::from_millis(100),
    )
    .await;
    let (registry, mut manager) = connect_manager(&server.url, "modern", true, true).await;

    let started = Instant::now();
    let outcomes = dispatch_burst(
        &registry,
        "mcp_modern_slow_op",
        (0..10)
            .map(|i| json!({"i": i, "region": format!("zone-{i}")}))
            .collect(),
    )
    .await;

    assert_eq!(server.stats.max_in_flight.load(Ordering::SeqCst), 10);
    assert!(started.elapsed() < Duration::from_millis(600));
    for (idx, outcome) in outcomes {
        assert_success_result(&outcome, &format!("modern:{idx}:zone-{idx}"));
    }
    manager.disconnect("modern").await.unwrap();
}

async fn dispatch_legacy_sse_post(
    payload: Value,
    stats: Arc<ServerStats>,
    reply_tx: tokio::sync::mpsc::UnboundedSender<Value>,
) {
    let id = payload.get("id").cloned();
    let reply = match payload["method"].as_str().unwrap_or_default() {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "legacy-sse"}
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {"tools": [{
                "name": "slow_op",
                "description": "legacy",
                "inputSchema": {
                    "type": "object",
                    "properties": {"i": {"type": "integer"}},
                    "required": ["i"]
                }
            }]}
        }),
        "tools/call" => {
            stats.enter_call();
            tokio::time::sleep(Duration::from_millis(35)).await;
            let idx = payload["params"]["arguments"]["i"].as_i64().unwrap_or(-1);
            stats.leave_call();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"content": [{"type": "text", "text": format!("legacy:{idx}")}]}
            })
        }
        _ => return,
    };
    let _ = reply_tx.send(reply);
}

async fn serve_legacy_sse_stream(
    mut stream: TcpStream,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<Value>,
) {
    let opening = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
        "event: endpoint\r\ndata: /mcp/messages?s=legacy\r\n\r\n"
    );
    let _ = stream.write_all(opening.as_bytes()).await;
    while let Some(reply) = rx.recv().await {
        let frame = format!("event: message\ndata: {reply}\n\n");
        if stream.write_all(frame.as_bytes()).await.is_err() {
            break;
        }
    }
}

async fn handle_legacy_sse_connection(
    mut stream: TcpStream,
    stats: &Arc<ServerStats>,
    reply_tx: &tokio::sync::mpsc::UnboundedSender<Value>,
    reply_rx_opt: &mut Option<tokio::sync::mpsc::UnboundedReceiver<Value>>,
) {
    let Some(req) = read_http_request(&mut stream).await else {
        return;
    };
    if req.head.starts_with("GET /mcp ") {
        let _ = write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            None,
            b"",
        )
        .await;
    } else if req.head.starts_with("POST /mcp ") {
        let _ = write_http_response(&mut stream, "404 Not Found", "text/plain", None, b"").await;
    } else if req.head.starts_with("GET /mcp/sse ") {
        if let Some(rx) = reply_rx_opt.take() {
            tokio::spawn(serve_legacy_sse_stream(stream, rx));
        }
    } else if req.head.starts_with("POST /mcp/messages?s=legacy ") {
        let payload: Value = serde_json::from_str(&req.body).unwrap();
        let _ =
            write_http_response(&mut stream, "202 Accepted", "text/plain", None, b"Accepted").await;
        tokio::spawn(dispatch_legacy_sse_post(
            payload,
            Arc::clone(stats),
            reply_tx.clone(),
        ));
    }
}

async fn start_legacy_sse_server() -> (String, Arc<ServerStats>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let stats = Arc::new(ServerStats::default());
    let stats_clone = Arc::clone(&stats);
    let task = tokio::spawn(async move {
        let (reply_tx, reply_rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
        let mut reply_rx_opt = Some(reply_rx);
        while let Ok((stream, _)) = listener.accept().await {
            handle_legacy_sse_connection(stream, &stats_clone, &reply_tx, &mut reply_rx_opt).await;
        }
    });
    (url, stats, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_stateful_sse_stays_serialized_even_when_parallel_is_enabled() {
    let (url, stats, stub) = start_legacy_sse_server().await;
    let (registry, mut manager) = connect_manager(&url, "legacy", true, false).await;

    let outcomes = dispatch_burst(
        &registry,
        "mcp_legacy_slow_op",
        (0..4).map(|i| json!({"i": i})).collect(),
    )
    .await;

    assert_eq!(stats.max_in_flight.load(Ordering::SeqCst), 1);
    for (idx, outcome) in outcomes {
        assert_success_result(&outcome, &format!("legacy:{idx}"));
    }
    manager.disconnect("legacy").await.unwrap();
    stub.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_expired_404_during_10_concurrent_calls_triggers_single_reconnect_and_succeeds() {
    let server = start_stub_server(
        ServerKind::Streamable {
            use_sessions: true,
            sse_tool_replies: false,
        },
        Duration::from_millis(120),
    )
    .await;
    let (registry, mut manager) = connect_manager(&server.url, "srv", true, false).await;
    assert_eq!(server.stats.initialize_count.load(Ordering::SeqCst), 1);

    server.stats.active_session.store(999, Ordering::SeqCst);
    let outcomes = dispatch_burst(
        &registry,
        "mcp_srv_slow_op",
        (0..10).map(|i| json!({"i": i})).collect(),
    )
    .await;

    assert_eq!(server.stats.initialize_count.load(Ordering::SeqCst), 2);
    assert_eq!(server.stats.tool_calls.load(Ordering::SeqCst), 10);
    for (idx, outcome) in outcomes {
        assert_success_result(&outcome, &format!("done:{idx}"));
    }

    server.stats.active_session.store(9999, Ordering::SeqCst);
    server.stats.reject_connects.store(true, Ordering::SeqCst);
    let failed = dispatch_burst(
        &registry,
        "mcp_srv_slow_op",
        (0..10).map(|i| json!({"i": i})).collect(),
    )
    .await;
    assert_eq!(server.stats.initialize_count.load(Ordering::SeqCst), 2);
    assert!(failed.iter().all(|(_, o)| o.is_error()));
    manager.disconnect("srv").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn always_404_session_retries_at_most_once_without_looping() {
    let server = start_stub_server(
        ServerKind::Streamable {
            use_sessions: true,
            sse_tool_replies: false,
        },
        Duration::from_millis(10),
    )
    .await;
    let (registry, mut manager) = connect_manager(&server.url, "srv", true, false).await;

    server.stats.always_404_calls.store(true, Ordering::SeqCst);
    let outcome = registry
        .dispatch_async_outcome("mcp_srv_slow_op", json!({"i": 1}))
        .await;
    assert!(outcome.is_error(), "{outcome:?}");
    assert_eq!(server.stats.initialize_count.load(Ordering::SeqCst), 2);
    manager.disconnect("srv").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streamable_mid_flight_drop_reconnects_once_without_resending() {
    let server = start_stub_server(
        ServerKind::Streamable {
            use_sessions: true,
            sse_tool_replies: false,
        },
        Duration::from_millis(120),
    )
    .await;
    let (registry, mut manager) = connect_manager(&server.url, "srv", true, false).await;
    assert_eq!(server.stats.initialize_count.load(Ordering::SeqCst), 1);

    server.stats.drop_next_calls.store(10, Ordering::SeqCst);
    let dropped = dispatch_burst(
        &registry,
        "mcp_srv_slow_op",
        (0..10).map(|i| json!({"i": i})).collect(),
    )
    .await;
    assert!(dropped.iter().all(|(_, o)| o.is_error()));
    assert_eq!(server.stats.initialize_count.load(Ordering::SeqCst), 2);
    assert_eq!(server.stats.tool_calls.load(Ordering::SeqCst), 0);

    server.stats.drop_next_calls.store(0, Ordering::SeqCst);
    registry.reset_circuit_breaker();

    let recovered = dispatch_burst(
        &registry,
        "mcp_srv_slow_op",
        (0..10).map(|i| json!({"i": i})).collect(),
    )
    .await;
    for (idx, outcome) in recovered {
        assert_success_result(&outcome, &format!("done:{idx}"));
    }
    let max_in_flight = server.stats.max_in_flight.load(Ordering::SeqCst);
    assert!(max_in_flight >= 8, "expected >= 8, got {max_in_flight}");
    manager.disconnect("srv").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modern_mid_flight_drop_recovers_without_rediscovery() {
    let modern = start_stub_server(
        ServerKind::Modern {
            sse_tool_replies: false,
        },
        Duration::from_millis(40),
    )
    .await;
    let (registry, mut manager) = connect_manager(&modern.url, "modern", true, true).await;
    assert_eq!(modern.stats.discover_count.load(Ordering::SeqCst), 1);

    modern.stats.drop_next_calls.store(5, Ordering::SeqCst);
    let dropped = dispatch_burst(
        &registry,
        "mcp_modern_slow_op",
        (0..5).map(|i| json!({"i": i})).collect(),
    )
    .await;
    assert!(dropped.iter().all(|(_, o)| o.is_error()));
    assert_eq!(modern.stats.discover_count.load(Ordering::SeqCst), 1);

    modern.stats.drop_next_calls.store(0, Ordering::SeqCst);
    registry.reset_circuit_breaker();

    let ok = dispatch_burst(
        &registry,
        "mcp_modern_slow_op",
        (0..5).map(|i| json!({"i": i})).collect(),
    )
    .await;
    for (idx, outcome) in ok {
        assert_success_result(&outcome, &format!("modern:{idx}:none"));
    }
    manager.disconnect("modern").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_or_cancelled_slow_call_does_not_block_9_concurrent_fast_calls() {
    let server = start_stub_server(
        ServerKind::Streamable {
            use_sessions: true,
            sse_tool_replies: true,
        },
        Duration::from_millis(50),
    )
    .await;
    let (registry, mut manager) = connect_manager(&server.url, "srv", true, false).await;

    let slow_reg = Arc::clone(&registry);
    let slow_task = tokio::spawn(async move {
        tokio::time::timeout(
            Duration::from_millis(120),
            slow_reg.dispatch_async_outcome("mcp_srv_slow_op", json!({"i": 999, "delay_ms": 2500})),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(15)).await;

    let started = Instant::now();
    let fast_outcomes = dispatch_burst(
        &registry,
        "mcp_srv_slow_op",
        (0..9).map(|i| json!({"i": i, "delay_ms": 60})).collect(),
    )
    .await;
    let fast_elapsed = started.elapsed();

    assert!(
        fast_elapsed < Duration::from_millis(450),
        "got {fast_elapsed:?}"
    );
    for (idx, outcome) in fast_outcomes {
        assert_success_result(&outcome, &format!("done:{idx}"));
    }
    assert!(slow_task.await.unwrap().is_err());

    let follow_up = registry
        .dispatch_async_outcome("mcp_srv_slow_op", json!({"i": 42, "delay_ms": 10}))
        .await;
    assert_success_result(&follow_up, "done:42");
    manager.disconnect("srv").await.unwrap();
}
