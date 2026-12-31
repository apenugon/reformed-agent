// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_http(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let len = header_value(&head, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < end + len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[end..end + len]).into_owned();
    Some((head, body))
}

fn header_value(head: &str, target: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(target)
            .then(|| v.trim().to_string())
    })
}

async fn reply_http(stream: &mut TcpStream, status: &str, headers: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn reply_json(stream: &mut TcpStream, extra_headers: &str, body: &Value) {
    let headers = format!("Content-Type: application/json\r\n{extra_headers}");
    reply_http(stream, "200 OK", &headers, &body.to_string()).await;
}

async fn spawn_http_stub<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(String, Value, TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Some((head, body)) = read_http(&mut stream).await else {
                    return;
                };
                if head.starts_with("GET ") {
                    reply_http(
                        &mut stream,
                        "200 OK",
                        "Content-Type: application/json\r\n",
                        "{}",
                    )
                    .await;
                    return;
                }
                let req: Value = serde_json::from_str(&body).unwrap();
                handler(head, req, stream).await;
            });
        }
    });
    (url, task)
}

async fn handle_handshake(
    req: &Value,
    stream: &mut TcpStream,
    session_id: &str,
    tools: Value,
) -> bool {
    match req["method"].as_str().unwrap_or_default() {
        "initialize" => {
            let r = json!({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"stub"}}});
            let extra = if session_id.is_empty() {
                String::new()
            } else {
                format!("Mcp-Session-Id: {session_id}\r\n")
            };
            reply_json(stream, &extra, &r).await;
            true
        }
        "notifications/initialized" => {
            reply_http(stream, "202 Accepted", "", "").await;
            true
        }
        "tools/list" => {
            let r = json!({"jsonrpc":"2.0","id":req["id"],"result":{"tools": tools}});
            reply_json(stream, "", &r).await;
            true
        }
        _ => false,
    }
}

async fn connect_test_client(url: &str, parallel: bool, modern_http: bool) -> SharedMcpClient {
    let mut cfg = McpServerConfig::http(url).with_parallel_tool_calls(parallel);
    if modern_http {
        cfg.modern_http = Some(true);
    }
    let mut client = McpClient::new(cfg);
    client.call_timeout_override = Some(Duration::from_millis(80));
    client.connect().await.unwrap();
    Arc::new(tokio::sync::Mutex::new(client))
}

#[test]
fn parallel_error_classification_and_default_transport_hooks() {
    assert!(is_parallel_connection_drop(&McpError::ConnectionClosed));
    assert!(is_parallel_connection_drop(&McpError::ConnectionError(
        "HTTP send failed: reset".into()
    )));
    assert!(is_parallel_connection_drop(&McpError::ConnectionError(
        "Failed to read response: eof".into()
    )));
    assert!(!is_parallel_connection_drop(&McpError::ConnectionError(
        "HTTP error 500: boom".into()
    )));
    assert!(matches!(
        classify_parallel_transport_error(true, true, McpError::ConnectionClosed),
        ParallelCallFailure::Terminal(_)
    ));
    assert!(matches!(
        classify_parallel_transport_error(false, true, McpError::ResourceNotFound("404".into())),
        ParallelCallFailure::SessionExpired(_)
    ));
    assert!(matches!(
        classify_parallel_transport_error(false, false, McpError::ResourceNotFound("404".into())),
        ParallelCallFailure::Terminal(_)
    ));
    assert!(matches!(
        classify_parallel_transport_error(false, false, McpError::ConnectionClosed),
        ParallelCallFailure::ConnectionDropped(_)
    ));

    let mut stdio = StdioTransport::new("echo", &[], &HashMap::new(), false);
    assert!(stdio.parallel_http_snapshot().is_none());
    stdio.set_session_id("ignored".into());
}

#[tokio::test]
async fn streamable_parallel_timeout_policy_deny_and_unavailable_reconnect_guard() {
    let (url, stub) = spawn_http_stub(|_, req, mut stream| async move {
        let tools = json!([{"name":"ok","inputSchema":{"type":"object"}}]);
        if !handle_handshake(&req, &mut stream, "s1", tools).await && req["method"] == "tools/call"
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;

    let shared = connect_test_client(&url, true, false).await;
    let available = Arc::new(AtomicBool::new(true));
    let err = call_tool_shared(&shared, &available, "ok", json!({}))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("MCP call timed out"), "{err}");

    shared.lock().await.config.denied_tools = vec!["ok".into()];
    let denied = call_tool_shared(&shared, &available, "ok", json!({}))
        .await
        .unwrap_err();
    assert!(matches!(denied, McpError::Config(_)), "{denied:?}");

    let generation = shared.lock().await.connection_generation;
    available.store(false, Ordering::SeqCst);
    assert!(!coordinate_reconnect(&shared, &available, generation)
        .await
        .unwrap());

    shared.lock().await.disconnect().await.unwrap();
    assert!(shared.lock().await.transport.is_none());
    stub.abort();
}

#[tokio::test]
async fn modern_parallel_timeout_silent_keepalive_and_unstarted_snapshot() {
    let (url, stub) = spawn_http_stub(|_, req, mut stream| async move {
        match req["method"].as_str().unwrap_or_default() {
            "server/discover" => {
                let r = json!({"jsonrpc":"2.0","id":req["id"],"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}});
                reply_json(&mut stream, "", &r).await;
            }
            "tools/list" => {
                let r = json!({"jsonrpc":"2.0","id":req["id"],"result":{"resultType":"complete","tools":[{"name":"ok","inputSchema":{"type":"object"}}]}});
                reply_json(&mut stream, "", &r).await;
            }
            "tools/call" => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            _ => {}
        }
    })
    .await;

    let shared = connect_test_client(&url, true, true).await;
    let avail = Arc::new(AtomicBool::new(true));
    let (probe, probed_gen) = keepalive_probe_shared(&shared).await;
    assert!(probe.is_ok() && probed_gen.is_none());
    let err = call_tool_shared(&shared, &avail, "ok", json!({}))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("MCP tools/call timed out"),
        "{err}"
    );

    let unstarted = HttpSseTransport::new(&url, None);
    assert!(unstarted.parallel_http_snapshot().is_none());
    stub.abort();
}

async fn handle_rotation_call(step: usize, req_id: &Value, stream: &mut TcpStream) {
    match step {
        0 => {
            let sse = format!(
                "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}}\n\ndata: {{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"sampling/createMessage\",\"params\":{{\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}]}}}}\n\ndata: [{{\"jsonrpc\":\"2.0\",\"id\":9999,\"result\":{{}}}},{{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"rotated\"}}]}}}}]\n\n"
            );
            reply_http(
                stream,
                "200 OK",
                "Content-Type: text/event-stream\r\nMcp-Session-Id: s-rotated\r\n",
                &sse,
            )
            .await;
        }
        1 => {
            let r = json!({"jsonrpc":"2.0","id":req_id,"result":{"content":[{"type":"text","text":"same-sid"}]}});
            reply_json(stream, "Mcp-Session-Id: s-rotated\r\n", &r).await;
        }
        2 => {
            reply_http(stream, "200 OK", "Content-Type: application/json\r\n", "42").await;
        }
        _ => {
            reply_http(stream, "202 Accepted", "", "").await;
        }
    }
}

async fn spawn_rotation_stub() -> (
    String,
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let seen_sids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_sids);
    let call_step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (url, stub) = spawn_http_stub(move |head, req, mut stream| {
        let seen = Arc::clone(&seen_clone);
        let step = Arc::clone(&call_step);
        async move {
            let tools = json!([{"name":"op","inputSchema":{"type":"object"}}]);
            if handle_handshake(&req, &mut stream, "s-init", tools).await {
                return;
            }
            if req["method"] == "tools/call" {
                let sid = header_value(&head, "mcp-session-id").unwrap_or_default();
                seen.lock().unwrap().push(sid);
                let n = step.fetch_add(1, Ordering::SeqCst);
                handle_rotation_call(n, &req["id"], &mut stream).await;
            } else {
                reply_http(&mut stream, "202 Accepted", "", "").await;
            }
        }
    })
    .await;
    (url, seen_sids, stub)
}

#[tokio::test]
async fn parallel_session_rotation_and_streamable_message_edge_cases() {
    let (url, seen_sids, stub) = spawn_rotation_stub().await;
    let shared = connect_test_client(&url, true, false).await;
    shared.lock().await.call_timeout_override = Some(Duration::from_secs(3));
    let available = Arc::new(AtomicBool::new(true));

    assert_eq!(
        call_tool_shared(&shared, &available, "op", json!({}))
            .await
            .unwrap(),
        "rotated"
    );
    assert_eq!(
        call_tool_shared(&shared, &available, "op", json!({}))
            .await
            .unwrap(),
        "same-sid"
    );
    let non_obj = call_tool_shared(&shared, &available, "op", json!({}))
        .await
        .unwrap_err();
    assert!(matches!(non_obj, McpError::Protocol { code: -32600, .. }));
    let empty = call_tool_shared(&shared, &available, "op", json!({}))
        .await
        .unwrap_err();
    assert!(empty.to_string().contains("No pending response"), "{empty}");

    sync_rotated_session_id(&shared, 9999, Some("s-rotated"), Some("s-stale".into())).await;
    let snapshot = shared
        .lock()
        .await
        .transport
        .as_ref()
        .unwrap()
        .parallel_http_snapshot()
        .unwrap();
    assert_eq!(snapshot.session_id(), Some("s-rotated"));
    let sids = seen_sids.lock().unwrap().clone();
    assert_eq!(
        (sids[0].as_str(), sids[1].as_str()),
        ("s-init", "s-rotated")
    );
    stub.abort();
}

async fn handle_ping_mode(
    mode: usize,
    req_id: &Value,
    stream: &mut TcpStream,
    ping_started: &tokio::sync::Notify,
) {
    match mode {
        0 => {
            reply_json(
                stream,
                "",
                &json!({"jsonrpc":"2.0","id":req_id,"result":{}}),
            )
            .await
        }
        1 => {
            let r = json!({"jsonrpc":"2.0","id":req_id,"error":{"code":-32601,"message":"Method not found"}});
            reply_json(stream, "", &r).await;
        }
        2 => {
            let r = json!({"jsonrpc":"2.0","id":req_id,"error":{"code":-32000,"message":"ping failure"}});
            reply_json(stream, "", &r).await;
        }
        3 => tokio::time::sleep(Duration::from_millis(250)).await,
        _ => {
            ping_started.notify_one();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

struct KeepaliveStub {
    url: String,
    ping_mode: Arc<std::sync::atomic::AtomicUsize>,
    tools_empty: Arc<AtomicBool>,
    ping_started: Arc<tokio::sync::Notify>,
    init_count: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for KeepaliveStub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_keepalive_stub() -> KeepaliveStub {
    let ping_mode = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tools_empty = Arc::new(AtomicBool::new(false));
    let ping_started = Arc::new(tokio::sync::Notify::new());
    let init_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (m, e, ps, ic) = (
        Arc::clone(&ping_mode),
        Arc::clone(&tools_empty),
        Arc::clone(&ping_started),
        Arc::clone(&init_count),
    );
    let (url, task) = spawn_http_stub(move |_, req, mut stream| {
        let (m, e, ps, ic) = (
            Arc::clone(&m),
            Arc::clone(&e),
            Arc::clone(&ps),
            Arc::clone(&ic),
        );
        async move {
            if req["method"] == "initialize" {
                ic.fetch_add(1, Ordering::SeqCst);
            }
            let tools = if e.load(Ordering::SeqCst) {
                json!([])
            } else {
                json!([{"name":"op","inputSchema":{"type":"object"}}])
            };
            if handle_handshake(&req, &mut stream, "s1", tools).await {
                return;
            }
            if req["method"] == "ping" {
                handle_ping_mode(m.load(Ordering::SeqCst), &req["id"], &mut stream, &ps).await;
            }
        }
    })
    .await;
    KeepaliveStub {
        url,
        ping_mode,
        tools_empty,
        ping_started,
        init_count,
        task,
    }
}

#[tokio::test]
async fn parallel_keepalive_probe_handles_ok_fallback_error_and_timeout() {
    let stub = start_keepalive_stub().await;
    let shared = connect_test_client(&stub.url, true, false).await;
    let (res, probed_gen) = keepalive_probe_shared(&shared).await;
    assert!(res.is_ok() && probed_gen.is_some());

    stub.ping_mode.store(1, Ordering::SeqCst);
    assert!(keepalive_probe_shared(&shared).await.0.is_ok());
    assert!(shared.lock().await.ping_unsupported);

    stub.tools_empty.store(true, Ordering::SeqCst);
    let empty = connect_test_client(&stub.url, true, false).await;
    assert!(matches!(
        keepalive_probe_shared(&empty).await.0,
        Err(McpError::MethodNotFound(_))
    ));

    stub.ping_mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        keepalive_probe_shared(&empty).await.0,
        Err(McpError::Protocol { code: -32000, .. })
    ));

    stub.ping_mode.store(3, Ordering::SeqCst);
    assert!(matches!(
        keepalive_probe_shared(&empty).await.0,
        Err(McpError::ConnectionError(ref msg)) if msg.contains("keepalive ping timed out")
    ));
}

async fn trigger_keepalive_tick(
    name: &str,
    url: &str,
    shared: &SharedMcpClient,
    shutdown: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    let cfg = McpServerConfig::http(url)
        .with_parallel_tool_calls(true)
        .with_keepalive_interval(MIN_MCP_KEEPALIVE_INTERVAL_SECS);
    let step = Duration::from_secs(MIN_MCP_KEEPALIVE_INTERVAL_SECS) + Duration::from_millis(1);
    tokio::time::pause();
    let task = spawn_keepalive_task(
        name.into(),
        &cfg,
        Arc::downgrade(shared),
        Arc::new(AtomicBool::new(true)),
        shutdown,
    )
    .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(step).await;
    tokio::time::resume();
    task
}

#[tokio::test]
async fn parallel_keepalive_task_releases_lock_and_skips_stale_reconnect() {
    let stub = start_keepalive_stub().await;
    stub.ping_mode.store(4, Ordering::SeqCst);
    let shared_ka = connect_test_client(&stub.url, true, false).await;
    shared_ka.lock().await.call_timeout_override = Some(Duration::from_millis(120));
    let shutdown = Arc::new(AtomicBool::new(false));
    let task = trigger_keepalive_tick("ka-gen", &stub.url, &shared_ka, Arc::clone(&shutdown)).await;
    tokio::time::timeout(Duration::from_secs(2), stub.ping_started.notified())
        .await
        .expect("keepalive ping reached server");
    let advanced = {
        let mut guard = tokio::time::timeout(Duration::from_millis(40), shared_ka.lock())
            .await
            .expect("client lock stays free during parallel keepalive ping");
        guard.connection_generation = guard.connection_generation.wrapping_add(1);
        guard.connection_generation
    };
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(shared_ka.lock().await.connection_generation, advanced);
    shutdown.store(true, Ordering::SeqCst);
    task.abort();
}

#[tokio::test]
async fn parallel_keepalive_task_reconnects_when_generation_is_unchanged() {
    let stub = start_keepalive_stub().await;
    stub.ping_mode.store(2, Ordering::SeqCst);
    let shared_rec = connect_test_client(&stub.url, true, false).await;
    let initial_gen = shared_rec.lock().await.connection_generation;
    let init_before = stub.init_count.load(Ordering::SeqCst);
    let shutdown = Arc::new(AtomicBool::new(false));
    let task =
        trigger_keepalive_tick("ka-rec", &stub.url, &shared_rec, Arc::clone(&shutdown)).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while shared_rec.lock().await.connection_generation == initial_gen {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("keepalive reconnect should advance connection_generation");
    assert!(stub.init_count.load(Ordering::SeqCst) > init_before);
    shutdown.store(true, Ordering::SeqCst);
    task.abort();
}

struct StaleCallTransport {
    replies: VecDeque<Value>,
}

#[async_trait::async_trait]
impl McpTransport for StaleCallTransport {
    async fn start(&mut self) -> Result<(), McpError> {
        Ok(())
    }

    async fn send(&mut self, message: Value) -> Result<(), McpError> {
        if message["method"] == "tools/call" {
            return Err(McpError::ConnectionClosed);
        }
        Ok(())
    }

    async fn receive(&mut self) -> Result<Value, McpError> {
        self.replies
            .pop_front()
            .ok_or_else(|| McpError::ConnectionError("no scripted reply".into()))
    }

    async fn close(&mut self) -> Result<(), McpError> {
        Ok(())
    }
}

#[tokio::test]
async fn manager_call_tool_stale_reconnect_advances_connection_generation() {
    let (url, stub) = spawn_http_stub(|_, req, mut stream| async move {
        let tools = json!([{"name":"op","inputSchema":{"type":"object"}}]);
        let _ = handle_handshake(&req, &mut stream, "", tools).await;
    })
    .await;

    let transport = StaleCallTransport {
        replies: VecDeque::from([
            json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"stale"}}}),
            json!({"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"op","inputSchema":{"type":"object"}}]}}),
        ]),
    };
    let mut manager = McpManager::new(Arc::new(ToolRegistry::new()));
    manager
        .connect_with_transport_for_test("srv", McpServerConfig::http(&url), Box::new(transport))
        .await
        .unwrap();
    let gen_before = manager.clients["srv"]
        .client
        .lock()
        .await
        .connection_generation;

    let err = manager.call_tool("srv", "op", json!({})).await.unwrap_err();
    assert!(matches!(err, McpError::ConnectionClosed));
    let gen_after = manager.clients["srv"]
        .client
        .lock()
        .await
        .connection_generation;
    assert_eq!(gen_after, gen_before + 1);
    manager.disconnect("srv").await.unwrap();
    stub.abort();
}
