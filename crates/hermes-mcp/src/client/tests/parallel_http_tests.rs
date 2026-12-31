// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub(super) async fn read_http(stream: &mut TcpStream) -> Option<(String, String)> {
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

pub(super) fn header_value(head: &str, target: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(target)
            .then(|| v.trim().to_string())
    })
}

pub(super) async fn reply_http(stream: &mut TcpStream, status: &str, headers: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

pub(super) async fn reply_json(stream: &mut TcpStream, extra_headers: &str, body: &Value) {
    let headers = format!("Content-Type: application/json\r\n{extra_headers}");
    reply_http(stream, "200 OK", &headers, &body.to_string()).await;
}

pub(super) async fn spawn_http_stub<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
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

pub(super) async fn handle_handshake(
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

pub(super) async fn connect_test_client(
    url: &str,
    parallel: bool,
    modern_http: bool,
) -> SharedMcpClient {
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

async fn spawn_counting_op_stub() -> (
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (inf, pk) = (Arc::clone(&in_flight), Arc::clone(&peak));
    let (url, stub) = spawn_http_stub(move |_, req, mut stream| {
        let (inf, pk) = (Arc::clone(&inf), Arc::clone(&pk));
        async move {
            let tools = json!([{"name":"op","inputSchema":{"type":"object"}}]);
            if handle_handshake(&req, &mut stream, "s1", tools).await {
                return;
            }
            if req["method"] == "tools/call" {
                let cur = inf.fetch_add(1, Ordering::SeqCst) + 1;
                pk.fetch_max(cur, Ordering::SeqCst);
                let ms = req["params"]["arguments"]["ms"].as_u64().unwrap_or(45);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                inf.fetch_sub(1, Ordering::SeqCst);
                let r = json!({"jsonrpc":"2.0","id":req["id"],"result":{"content":[{"type":"text","text":"ok"}]}});
                reply_json(&mut stream, "", &r).await;
            }
        }
    })
    .await;
    (url, peak, stub)
}

#[tokio::test]
async fn parallel_limiter_bounds_in_flight_and_releases_permits_on_cancel() {
    let (url, peak, stub) = spawn_counting_op_stub().await;
    let shared = connect_test_client(&url, true, false).await;
    let limiter = Arc::new(tokio::sync::Semaphore::new(2));
    {
        let mut guard = shared.lock().await;
        guard.call_timeout_override = Some(Duration::from_secs(3));
        guard.parallel_call_limiter = Arc::clone(&limiter);
    }
    let avail = Arc::new(AtomicBool::new(true));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let (s, a) = (Arc::clone(&shared), Arc::clone(&avail));
        tasks.spawn(async move { call_tool_shared(&s, &a, "op", json!({"ms": 40})).await });
    }
    while let Some(res) = tasks.join_next().await {
        assert_eq!(res.unwrap().unwrap(), "ok");
    }
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert_eq!(limiter.available_permits(), 2);

    // Cancelling a slow call releases its semaphore permit immediately.
    let timed_out = tokio::time::timeout(
        Duration::from_millis(25),
        call_tool_shared(&shared, &avail, "op", json!({"ms": 400})),
    )
    .await;
    assert!(timed_out.is_err());
    assert_eq!(limiter.available_permits(), 2);
    assert_eq!(
        call_tool_shared(&shared, &avail, "op", json!({"ms": 10}))
            .await
            .unwrap(),
        "ok"
    );
    assert_eq!(limiter.available_permits(), 2);
    stub.abort();
}

#[tokio::test]
async fn stale_generation_blocks_reverse_request_and_disconnected_wait_fallback() {
    let (url, stub) = spawn_http_stub(|_, req, mut stream| async move {
        let tools = json!([{"name":"op","inputSchema":{"type":"object"}}]);
        let _ = handle_handshake(&req, &mut stream, "s1", tools).await;
    })
    .await;
    let shared = connect_test_client(&url, true, false).await;
    let stale_err = parse_streamable_messages(
        &shared,
        9999,
        1,
        vec![json!({"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{}})],
    )
    .await
    .unwrap_err();
    assert!(matches!(stale_err, McpError::ConnectionClosed));

    // Exercise Wait -> disconnect -> Serial fallback path cleanly.
    let limiter = Arc::new(tokio::sync::Semaphore::new(1));
    let held = Arc::clone(&limiter).acquire_owned().await.unwrap();
    shared.lock().await.parallel_call_limiter = Arc::clone(&limiter);
    let avail = Arc::new(AtomicBool::new(true));
    let (s, a) = (Arc::clone(&shared), Arc::clone(&avail));
    let waiter = tokio::spawn(async move { call_tool_shared(&s, &a, "op", json!({})).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    shared.lock().await.disconnect().await.unwrap();
    drop(held);
    let fallback_err = waiter.await.unwrap().unwrap_err();
    assert!(fallback_err.to_string().contains("Not connected"));
    assert_eq!(limiter.available_permits(), 1);
    stub.abort();
}
