// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::parallel_http_tests::{
    connect_test_client, handle_handshake, reply_json, spawn_http_stub,
};
use super::*;
use serde_json::json;
use tokio::net::TcpStream;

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
        4 => {
            ping_started.notify_one();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        _ => {
            ping_started.notify_one();
            tokio::time::sleep(Duration::from_millis(45)).await;
            let r = json!({"jsonrpc":"2.0","id":req_id,"error":{"code":-32601,"message":"Method not found"}});
            reply_json(stream, "", &r).await;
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

#[tokio::test]
async fn parallel_keepalive_method_not_found_does_not_mutate_newer_generation() {
    let stub = start_keepalive_stub().await;
    stub.ping_mode.store(5, Ordering::SeqCst);
    let shared = connect_test_client(&stub.url, true, false).await;
    shared.lock().await.call_timeout_override = Some(Duration::from_secs(2));
    let probe_client = Arc::clone(&shared);
    let task = tokio::spawn(async move { keepalive_probe_shared(&probe_client).await });
    tokio::time::timeout(Duration::from_secs(2), stub.ping_started.notified())
        .await
        .expect("keepalive ping reached server");
    {
        let mut guard = shared.lock().await;
        guard.connection_generation = guard.connection_generation.wrapping_add(1);
    }
    let (res, _) = task.await.unwrap();
    assert!(matches!(res, Err(McpError::ConnectionClosed)));
    assert!(!shared.lock().await.ping_unsupported);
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
    let limiter_before = Arc::clone(&shared_rec.lock().await.parallel_call_limiter);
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
    assert!(Arc::ptr_eq(
        &limiter_before,
        &shared_rec.lock().await.parallel_call_limiter
    ));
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
    let (gen_before, limiter_before) = {
        let guard = manager.clients["srv"].client.lock().await;
        (
            guard.connection_generation,
            Arc::clone(&guard.parallel_call_limiter),
        )
    };

    let err = manager.call_tool("srv", "op", json!({})).await.unwrap_err();
    assert!(matches!(err, McpError::ConnectionClosed));
    let guard = manager.clients["srv"].client.lock().await;
    assert_eq!(guard.connection_generation, gen_before + 1);
    assert!(Arc::ptr_eq(&limiter_before, &guard.parallel_call_limiter));
    drop(guard);
    manager.disconnect("srv").await.unwrap();
    stub.abort();
}
