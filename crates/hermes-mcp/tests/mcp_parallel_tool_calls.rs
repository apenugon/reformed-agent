// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Integration tests for parallel HTTP MCP `tools/call` concurrency,
//! serialisation controls, modern HTTP parameter headers, and legacy SSE parity.

mod parallel_http_common;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hermes_tools::ToolExecutionOutcome;
use parallel_http_common::{
    assert_success_result, connect_manager, dispatch_burst, read_http_request, start_stub_server,
    write_http_response, ServerKind, ServerStats,
};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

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
