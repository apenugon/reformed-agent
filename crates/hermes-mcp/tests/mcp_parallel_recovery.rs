// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Integration tests for parallel HTTP MCP recovery: session-expired 404
//! coalescing, mid-flight disconnects, cancellation isolation, and bounded bursts.

mod parallel_http_common;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parallel_http_common::{
    assert_success_result, connect_manager, dispatch_burst, start_stub_server, ServerKind,
};
use serde_json::json;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_above_default_cap_stays_bounded_at_32_in_flight() {
    let server = start_stub_server(
        ServerKind::Streamable {
            use_sessions: true,
            sse_tool_replies: false,
        },
        Duration::from_millis(80),
    )
    .await;
    let (registry, mut manager) = connect_manager(&server.url, "srv", true, false).await;

    let outcomes = dispatch_burst(
        &registry,
        "mcp_srv_slow_op",
        (0..40).map(|i| json!({"i": i})).collect(),
    )
    .await;

    let max_in_flight = server.stats.max_in_flight.load(Ordering::SeqCst);
    assert!(
        (20..=32).contains(&max_in_flight),
        "expected bounded concurrency in 20..=32, got {max_in_flight}"
    );
    assert_eq!(server.stats.tool_calls.load(Ordering::SeqCst), 40);
    for (idx, outcome) in outcomes {
        assert_success_result(&outcome, &format!("done:{idx}"));
    }
    manager.disconnect("srv").await.unwrap();
}
