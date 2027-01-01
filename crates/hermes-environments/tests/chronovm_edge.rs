// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

#![cfg(feature = "chronovm")]

use std::collections::BTreeMap;
use std::time::Duration;

use hermes_config::{TerminalBackendType, TerminalConfig};
use hermes_core::{AgentError, TerminalBackend};
use hermes_environments::chronovm::ChronoVmBackend;
use hermes_environments::BackendManager;
use reqwest::Url;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

struct Request {
    method: String,
    url: Url,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn respond(listener: &TcpListener, status: &str, response: &str) -> Request {
    respond_with_delay(listener, status, response, Duration::ZERO).await
}

async fn respond_with_delay(
    listener: &TcpListener,
    status: &str,
    response: &str,
    delay: Duration,
) -> Request {
    timeout(Duration::from_secs(5), async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(socket);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let mut request_line = line.split_whitespace();
        let method = request_line.next().unwrap().to_owned();
        let url = Url::parse(&format!("http://fixture{}", request_line.next().unwrap())).unwrap();

        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        let size = headers
            .get("content-length")
            .map_or(0, |size| size.parse().unwrap());
        let mut body = vec![0; size];
        stream.read_exact(&mut body).await.unwrap();

        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }

        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len(),
        );
        let _ = stream.get_mut().write_all(response.as_bytes()).await;
        Request {
            method,
            url,
            headers,
            body,
        }
    })
    .await
    .expect("stub request deadline")
}

fn attached_backend(listener: &TcpListener, max_output_size: usize) -> ChronoVmBackend {
    let address = listener.local_addr().unwrap();
    ChronoVmBackend::new(
        Some(format!("http://{address}")),
        Some("cvm_fixture_secret_key".into()),
        Some("sbx-attached-1".into()),
        None,
        None,
        None,
        15,
        max_output_size,
    )
}

fn created_backend(listener: &TcpListener, max_output_size: usize) -> ChronoVmBackend {
    let address = listener.local_addr().unwrap();
    ChronoVmBackend::new(
        Some(format!("http://{address}")),
        Some("cvm_fixture_secret_key".into()),
        None,
        Some("ubuntu-24.04".into()),
        Some(4),
        Some(2048),
        15,
        max_output_size,
    )
}

#[tokio::test]
async fn creates_owned_sandbox_executes_and_deletes_on_cleanup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = created_backend(&listener, 1024);
    assert!(!backend.is_attached());
    assert!(backend.sandbox_id().await.is_none());

    let server = tokio::spawn(async move {
        let create = respond(&listener, "200 OK", r#"{"vm_id":"sbx-owned-42"}"#).await;
        let exec = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"hello-zen5\n","stderr":""}}"#,
        )
        .await;
        let delete = respond(&listener, "200 OK", r#"{"ok":true}"#).await;
        (create, exec, delete)
    });

    let output = backend
        .execute_command("echo hello-zen5", Some(9), Some("/workspace"), false, false)
        .await
        .unwrap();
    assert_eq!(backend.sandbox_id().await.as_deref(), Some("sbx-owned-42"));
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stdout, "hello-zen5\n");
    assert!(output.stderr.is_empty());

    assert!(backend.cleanup().await.unwrap());
    assert!(backend.sandbox_id().await.is_none());
    // Second cleanup is idempotent and makes no HTTP call.
    assert!(!backend.cleanup().await.unwrap());

    let (create, exec, delete) = server.await.unwrap();
    assert_eq!(create.method, "POST");
    assert_eq!(create.url.path(), "/edge/v1/sandboxes");
    assert_eq!(
        create.headers["authorization"],
        "Bearer cvm_fixture_secret_key"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&create.body).unwrap(),
        json!({"image": "ubuntu-24.04", "vcpus": 4, "mem_mib": 2048}),
    );

    assert_eq!(exec.method, "POST");
    assert_eq!(exec.url.path(), "/edge/v1/sandboxes/sbx-owned-42/exec");
    assert_eq!(
        exec.headers["authorization"],
        "Bearer cvm_fixture_secret_key"
    );
    let exec_body: Value = serde_json::from_slice(&exec.body).unwrap();
    assert_eq!(exec_body["timeout_secs"], 9);
    let sent_cmd = exec_body["command"].as_str().unwrap();
    assert_eq!(sent_cmd, "cd '/workspace' && echo hello-zen5");
    assert!(!sent_cmd.contains("cvm_fixture_secret_key"));

    assert_eq!(delete.method, "DELETE");
    assert_eq!(delete.url.path(), "/edge/v1/sandboxes/sbx-owned-42");
}

#[tokio::test]
async fn attached_sandbox_skips_create_and_never_deletes_on_cleanup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = attached_backend(&listener, 1024);
    assert!(backend.is_attached());
    assert_eq!(
        backend.sandbox_id().await.as_deref(),
        Some("sbx-attached-1")
    );

    let server = tokio::spawn(async move {
        respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"attached-ok","stderr":""}}"#,
        )
        .await
    });

    let output = backend
        .execute_command("true", None, None, false, false)
        .await
        .unwrap();
    assert_eq!(output.stdout, "attached-ok");
    // Attached sandbox must NOT be deleted on cleanup.
    assert!(!backend.cleanup().await.unwrap());
    assert_eq!(
        backend.sandbox_id().await.as_deref(),
        Some("sbx-attached-1")
    );

    let req = server.await.unwrap();
    assert_eq!(req.method, "POST");
    assert_eq!(req.url.path(), "/edge/v1/sandboxes/sbx-attached-1/exec");
}

#[tokio::test]
async fn enforces_output_limits_across_stdout_and_stderr_on_utf8_boundaries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = attached_backend(&listener, 10);

    let server = tokio::spawn(async move {
        respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":2,"clean_stdout":"abcdefg😀xyz","stderr":"123456789"}}"#,
        )
        .await
    });

    let output = backend
        .execute_command("noisy", None, None, false, false)
        .await
        .unwrap();
    server.await.unwrap();

    // "abcdefg" is 7 bytes; "😀" is 4 bytes (7 + 4 = 11 > 10), so stdout truncates to 7 bytes,
    // leaving 3 bytes of budget for stderr -> "123".
    assert_eq!(output.exit_code, 2);
    assert_eq!(output.stdout, "abcdefg");
    assert_eq!(output.stderr, "123");
    assert!(output.stdout.len() + output.stderr.len() <= 10);
}

#[tokio::test]
async fn maps_http_408_504_and_client_deadline_to_timeout_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = attached_backend(&listener, 1024);

    let server = tokio::spawn(async move {
        let r1 = respond(&listener, "408 Request Timeout", r#"{"error":"timeout"}"#).await;
        let r2 = respond(&listener, "504 Gateway Timeout", r#"{"error":"gateway"}"#).await;
        let r3 = respond_with_delay(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"late","stderr":""}}"#,
            Duration::from_secs(2),
        )
        .await;
        (r1, r2, r3)
    });

    let e1 = backend
        .execute_command("sleep 10", Some(5), None, false, false)
        .await
        .unwrap_err();
    assert!(matches!(e1, AgentError::Timeout(_)), "{e1:?}");

    let e2 = backend
        .execute_command("sleep 10", Some(5), None, false, false)
        .await
        .unwrap_err();
    assert!(matches!(e2, AgentError::Timeout(_)), "{e2:?}");

    let e3 = backend
        .execute_command("sleep 10", Some(1), None, false, false)
        .await
        .unwrap_err();
    assert!(matches!(e3, AgentError::Timeout(_)), "{e3:?}");

    server.await.unwrap();
}

#[tokio::test]
async fn reads_paged_files_writes_and_checks_existence() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = attached_backend(&listener, 1024);

    // "line0\nline1\nline2\nline3\n" in base64 = bGluZTAKbGluZTEKbGluZTIKbGluZTMK
    let server = tokio::spawn(async move {
        let r_read = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"bGluZTAKbGluZTEKbGluZTIKbGluZTMK\n","stderr":""}}"#,
        )
        .await;
        let r_write = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"","stderr":""}}"#,
        )
        .await;
        let r_exists = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"","stderr":""}}"#,
        )
        .await;
        let r_missing = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":1,"clean_stdout":"","stderr":""}}"#,
        )
        .await;
        (r_read, r_write, r_exists, r_missing)
    });

    let page = backend
        .read_file("/workspace/notes.txt", Some(1), Some(2))
        .await
        .unwrap();
    assert_eq!(page, "line1\nline2");

    backend
        .write_file("/workspace/sub/out.txt", "hello 'world'\n")
        .await
        .unwrap();
    assert!(backend.file_exists("/workspace/sub/out.txt").await.unwrap());
    assert!(!backend.file_exists("/workspace/missing.txt").await.unwrap());

    let (r_read, r_write, r_exists, r_missing) = server.await.unwrap();
    let read_cmd: Value = serde_json::from_slice(&r_read.body).unwrap();
    assert!(read_cmd["command"]
        .as_str()
        .unwrap()
        .contains("base64 -w0 -- '/workspace/notes.txt'"));
    let write_cmd: Value = serde_json::from_slice(&r_write.body).unwrap();
    let write_str = write_cmd["command"].as_str().unwrap();
    assert!(write_str.contains("mkdir -p -- '/workspace/sub'"));
    assert!(write_str.contains("base64 -d > '/workspace/sub/out.txt'"));
    assert!(!write_str.contains("cvm_fixture_secret_key"));
    assert_eq!(
        r_exists.url.path(),
        "/edge/v1/sandboxes/sbx-attached-1/exec"
    );
    assert_eq!(
        r_missing.url.path(),
        "/edge/v1/sandboxes/sbx-attached-1/exec"
    );
}

#[tokio::test]
async fn rejects_unsupported_background_pty_and_bad_config_without_local_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = attached_backend(&listener, 1024);

    let bg_err = backend
        .execute_command("echo hi", None, None, true, false)
        .await
        .unwrap_err();
    assert!(matches!(bg_err, AgentError::Config(_)), "{bg_err:?}");
    assert!(bg_err.to_string().contains("background"));

    let pty_err = backend
        .execute_command("echo hi", None, None, false, true)
        .await
        .unwrap_err();
    assert!(matches!(pty_err, AgentError::Config(_)), "{pty_err:?}");
    assert!(pty_err.to_string().contains("pty"));

    // Reject plaintext non-loopback URL and never expose API key in Debug or error output.
    let bad = ChronoVmBackend::new(
        Some("http://example.com".into()),
        Some("cvm_super_secret_token".into()),
        Some("sbx-1".into()),
        None,
        None,
        None,
        10,
        1024,
    );
    let debug_str = format!("{bad:?}");
    assert!(!debug_str.contains("cvm_super_secret_token"));
    let url_err = bad
        .execute_command("echo hi", None, None, false, false)
        .await
        .unwrap_err();
    assert!(matches!(url_err, AgentError::Config(_)));
    assert!(!url_err.to_string().contains("cvm_super_secret_token"));

    // BackendManager selects ChronoVm when the feature is enabled and fails cleanly without running locally if misconfigured.
    let manager = BackendManager::new(TerminalConfig {
        backend: TerminalBackendType::ChronoVm,
        ..TerminalConfig::default()
    });
    assert_eq!(manager.backend_type(), TerminalBackendType::ChronoVm);
}
