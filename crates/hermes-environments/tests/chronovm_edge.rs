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
#[cfg(unix)]
use serde_json::json;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::process::Command;
use tokio::time::timeout;

struct Request {
    method: String,
    url: Url,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut BufReader<tokio::net::TcpStream>) -> Request {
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
    Request {
        method,
        url,
        headers,
        body,
    }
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
        let req = read_request(&mut stream).await;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let http = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len(),
        );
        let _ = stream.get_mut().write_all(http.as_bytes()).await;
        req
    })
    .await
    .expect("stub request deadline")
}

async fn respond_chunked(listener: &TcpListener, status: &str, chunks: &[&str]) -> Request {
    timeout(Duration::from_secs(5), async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(socket);
        let req = read_request(&mut stream).await;
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.get_mut().write_all(head.as_bytes()).await;
        for chunk in chunks {
            let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
            if stream.get_mut().write_all(frame.as_bytes()).await.is_err() {
                break;
            }
        }
        let _ = stream.get_mut().write_all(b"0\r\n\r\n").await;
        req
    })
    .await
    .expect("stub chunked deadline")
}

/// Accepts one `/exec` HTTP request on `listener` and executes its `command`
/// locally with `sh -c` in `cwd` so Unix tests verify the exact in-sandbox
/// shell logic (paged reads, relative/atomic writes, failed cd) offline.
#[cfg(unix)]
async fn respond_by_running_sh_in(
    listener: &TcpListener,
    cwd: &std::path::Path,
) -> (Request, usize) {
    timeout(Duration::from_secs(5), async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(socket);
        let req = read_request(&mut stream).await;
        let req_json: Value = serde_json::from_slice(&req.body).unwrap();
        let cmd = req_json["command"].as_str().unwrap();
        let out = Command::new("sh")
            .args(["-c", cmd])
            .current_dir(cwd)
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        let payload = json!({
            "daemon": {
                "exit_code": out.status.code().unwrap_or(1),
                "clean_stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }
        })
        .to_string();
        let payload_len = payload.len();
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n{payload}",
        );
        stream.get_mut().write_all(http.as_bytes()).await.unwrap();
        (req, payload_len)
    })
    .await
    .expect("stub sh deadline")
}

fn backend(listener: &TcpListener, max_output_size: usize) -> ChronoVmBackend {
    let address = listener.local_addr().unwrap();
    ChronoVmBackend::new(
        Some(format!("http://{address}")),
        Some("cvm_fixture_secret_key".into()),
        Some("sbx-attached-1".into()),
        15,
        max_output_size,
    )
}

#[tokio::test]
async fn executes_nested_and_flat_exit_codes_and_redacts_secret_from_command() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);

    let server = tokio::spawn(async move {
        let r1 = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"nested-zero\n","stderr":""}}"#,
        )
        .await;
        let r2 = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":7,"clean_stdout":"nested-nonzero","stderr":"err"}}"#,
        )
        .await;
        let r3 = respond(
            &listener,
            "200 OK",
            r#"{"exit_code":0,"stdout":"flat-zero\n","stderr":""}"#,
        )
        .await;
        let r4 = respond(
            &listener,
            "200 OK",
            r#"{"exit_code":42,"stdout":"flat-nonzero","stderr":"boom"}"#,
        )
        .await;
        vec![r1, r2, r3, r4]
    });

    let o1 = backend
        .execute_command("echo nested", Some(9), Some("/workspace"), false, false)
        .await
        .unwrap();
    assert_eq!((o1.exit_code, o1.stdout.as_str()), (0, "nested-zero\n"));

    let o2 = backend
        .execute_command("exit 7", None, None, false, false)
        .await
        .unwrap();
    assert_eq!(
        (o2.exit_code, o2.stdout.as_str(), o2.stderr.as_str()),
        (7, "nested-nonzero", "err")
    );

    let o3 = backend
        .execute_command("echo flat", None, None, false, false)
        .await
        .unwrap();
    assert_eq!((o3.exit_code, o3.stdout.as_str()), (0, "flat-zero\n"));

    let o4 = backend
        .execute_command("exit 42", None, None, false, false)
        .await
        .unwrap();
    assert_eq!(
        (o4.exit_code, o4.stdout.as_str(), o4.stderr.as_str()),
        (42, "flat-nonzero", "boom")
    );

    let reqs = server.await.unwrap();
    for req in &reqs {
        assert_eq!(req.method, "POST");
        assert_eq!(req.url.path(), "/edge/v1/sandboxes/sbx-attached-1/exec");
        assert_eq!(
            req.headers["authorization"],
            "Bearer cvm_fixture_secret_key"
        );
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert!(!body["command"]
            .as_str()
            .unwrap()
            .contains("cvm_fixture_secret_key"));
    }
    let first_body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(first_body["timeout_secs"], 9);
    assert_eq!(
        first_body["command"],
        "cd /workspace || exit $?\necho nested"
    );
}

#[tokio::test]
async fn rejects_exec_responses_missing_exit_code() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);

    let server = tokio::spawn(async move {
        let _ = respond(&listener, "200 OK", r#"{}"#).await;
        let _ = respond(&listener, "200 OK", r#"{"daemon":{}}"#).await;
    });

    for cmd in ["echo empty", "echo empty-daemon"] {
        let err = backend
            .execute_command(cmd, None, None, false, false)
            .await
            .unwrap_err();
        assert!(matches!(err, AgentError::Io(_)), "{err:?}");
        assert!(err.to_string().contains("exit_code"));
    }

    server.await.unwrap();
}

#[tokio::test]
async fn enforces_output_limits_and_accepts_heavily_escaped_output() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 10);

    let server = tokio::spawn(async move {
        let _ = respond(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":2,"clean_stdout":"abcdefg😀xyz","stderr":"123456789"}}"#,
        )
        .await;
        // 10 NULs expand to 60 JSON bytes (6x max_output_size) and must still fit.
        let escaped = format!(
            r#"{{"daemon":{{"exit_code":0,"clean_stdout":"{}","stderr":""}}}}"#,
            r"\u0000".repeat(10)
        );
        let _ = respond(&listener, "200 OK", &escaped).await;
    });

    let output = backend
        .execute_command("noisy", None, None, false, false)
        .await
        .unwrap();
    assert_eq!(output.exit_code, 2);
    assert_eq!(output.stdout, "abcdefg");
    assert_eq!(output.stderr, "123");
    assert!(output.stdout.len() + output.stderr.len() <= 10);

    let esc_out = backend
        .execute_command("nuls", None, None, false, false)
        .await
        .unwrap();
    assert_eq!(esc_out.exit_code, 0);
    assert_eq!(esc_out.stdout.len(), 10);

    server.await.unwrap();
}

#[tokio::test]
async fn rejects_oversized_content_length_and_chunked_http_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 10);

    let server = tokio::spawn(async move {
        let huge = format!(
            r#"{{"daemon":{{"exit_code":0,"clean_stdout":"{}","stderr":""}}}}"#,
            "x".repeat(40 * 1024)
        );
        let _ = respond(&listener, "200 OK", &huge).await;
        let big_chunk = "y".repeat(12 * 1024);
        let _ = respond_chunked(
            &listener,
            "200 OK",
            &[
                r#"{"daemon":{"exit_code":0,"clean_stdout":""#,
                &big_chunk,
                &big_chunk,
                r#""}}"#,
            ],
        )
        .await;
    });

    for cmd in ["huge-len", "huge-stream"] {
        let err = backend
            .execute_command(cmd, None, None, false, false)
            .await
            .unwrap_err();
        assert!(matches!(err, AgentError::Io(_)), "{err:?}");
        assert!(err.to_string().contains("limit"));
    }

    server.await.unwrap();
}

#[tokio::test]
async fn maps_http_408_504_and_client_deadline_to_timeout_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);

    let server = tokio::spawn(async move {
        let _ = respond(&listener, "408 Request Timeout", r#"{"error":"timeout"}"#).await;
        let _ = respond(&listener, "504 Gateway Timeout", r#"{"error":"gateway"}"#).await;
        let _ = respond_with_delay(
            &listener,
            "200 OK",
            r#"{"daemon":{"exit_code":0,"clean_stdout":"late","stderr":""}}"#,
            Duration::from_secs(2),
        )
        .await;
    });

    for timeout_secs in [5, 5, 1] {
        let err = backend
            .execute_command("sleep 10", Some(timeout_secs), None, false, false)
            .await
            .unwrap_err();
        assert!(matches!(err, AgentError::Timeout(_)), "{err:?}");
    }

    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn paged_read_selects_in_sandbox_and_ignores_outside_invalid_utf8() {
    let dir = tempfile::tempdir().unwrap();
    let large_path = dir.path().join("large_mixed.bin");
    let mut raw = Vec::new();
    raw.extend_from_slice(b"\xff\xfe bad-prefix-line\n");
    for i in 1..400 {
        raw.extend_from_slice(
            format!("padding-line-{i:04}-0123456789abcdef0123456789abcdef\n").as_bytes(),
        );
    }
    raw.extend_from_slice(b"target-line-alpha\r\n\r\ntarget-line-beta\n");
    raw.extend_from_slice(b"\xff\xfe bad-suffix-line\n");
    for i in 0..400 {
        raw.extend_from_slice(
            format!("trailing-line-{i:04}-0123456789abcdef0123456789abcdef\n").as_bytes(),
        );
    }
    tokio::fs::write(&large_path, &raw).await.unwrap();
    assert!(raw.len() > 40 * 1024);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);
    let cwd = dir.path().to_path_buf();

    let server = tokio::spawn(async move {
        let (_, page_len) = respond_by_running_sh_in(&listener, &cwd).await;
        let (_, _) = respond_by_running_sh_in(&listener, &cwd).await;
        page_len
    });

    let page = backend
        .read_file(large_path.to_str().unwrap(), Some(400), Some(3))
        .await
        .unwrap();
    assert_eq!(page, "target-line-alpha\n\ntarget-line-beta");

    let bad_utf8 = backend
        .read_file(large_path.to_str().unwrap(), Some(0), Some(1))
        .await
        .unwrap_err();
    assert!(matches!(bad_utf8, AgentError::Io(_)));
    assert!(bad_utf8.to_string().contains("UTF-8"));

    let page_len = server.await.unwrap();
    assert!(
        page_len < 512,
        "expected small page transfer, got {page_len} bytes"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unpaged_and_zero_limit_reads_preserve_text_and_failures() {
    let dir = tempfile::tempdir().unwrap();
    let exact_path = dir.path().join("exact.txt");
    tokio::fs::write(&exact_path, "first\r\nsecond\n")
        .await
        .unwrap();
    let missing_path = dir.path().join("does-not-exist.txt");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);
    let cwd = dir.path().to_path_buf();

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let _ = respond_by_running_sh_in(&listener, &cwd).await;
        }
    });

    let exact = backend
        .read_file(exact_path.to_str().unwrap(), None, None)
        .await
        .unwrap();
    assert_eq!(exact, "first\r\nsecond\n");

    let zero = backend
        .read_file(exact_path.to_str().unwrap(), Some(0), Some(0))
        .await
        .unwrap();
    assert!(zero.is_empty());

    let missing_zero = backend
        .read_file(missing_path.to_str().unwrap(), Some(0), Some(0))
        .await
        .unwrap_err();
    assert!(matches!(missing_zero, AgentError::Io(_)));

    let missing_page = backend
        .read_file(missing_path.to_str().unwrap(), Some(0), Some(2))
        .await
        .unwrap_err();
    assert!(matches!(missing_page, AgentError::Io(_)));

    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn writes_nested_and_relative_files_and_checks_existence() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("sub").join("written.txt");
    let missing_path = dir.path().join("does-not-exist.txt");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);
    let cwd = dir.path().to_path_buf();

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let _ = respond_by_running_sh_in(&listener, &cwd).await;
        }
    });

    backend
        .write_file(out_path.to_str().unwrap(), "hello 'world'\n")
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(&out_path).await.unwrap(),
        "hello 'world'\n"
    );
    assert!(backend
        .file_exists(out_path.to_str().unwrap())
        .await
        .unwrap());
    assert!(!backend
        .file_exists(missing_path.to_str().unwrap())
        .await
        .unwrap());

    backend
        .write_file("notes.txt", "relative-ok\n")
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(dir.path().join("notes.txt"))
            .await
            .unwrap(),
        "relative-ok\n"
    );

    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn failed_write_preserves_original_bytes_and_failed_cd_aborts() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ro_dir = dir.path().join("readonly");
    tokio::fs::create_dir(&ro_dir).await.unwrap();
    let protected_path = ro_dir.join("keep.txt");
    tokio::fs::write(&protected_path, "original-bytes")
        .await
        .unwrap();
    tokio::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555))
        .await
        .unwrap();

    let missing_dir = dir.path().join("no-such-workdir");
    let touched_marker = dir.path().join("should-not-exist");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);
    let cwd = dir.path().to_path_buf();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let _ = respond_by_running_sh_in(&listener, &cwd).await;
        }
    });

    let fail_write = backend
        .write_file(protected_path.to_str().unwrap(), "corrupted")
        .await
        .unwrap_err();
    assert!(matches!(fail_write, AgentError::Io(_)));
    assert_eq!(
        tokio::fs::read_to_string(&protected_path).await.unwrap(),
        "original-bytes"
    );

    let bad_cd = backend
        .execute_command(
            &format!("echo ready; touch {}", touched_marker.display()),
            None,
            Some(missing_dir.to_str().unwrap()),
            false,
            false,
        )
        .await
        .unwrap();
    assert_ne!(bad_cd.exit_code, 0);
    assert!(
        !tokio::fs::try_exists(&touched_marker).await.unwrap(),
        "command ran after failed cd"
    );

    server.await.unwrap();
    let _ = tokio::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).await;
}

#[tokio::test]
async fn rejects_unsupported_background_pty_and_bad_config_without_local_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = backend(&listener, 1024);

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

    let no_id = ChronoVmBackend::new(
        Some("http://127.0.0.1:1".into()),
        Some("cvm_super_secret_token".into()),
        Some(String::new()),
        10,
        1024,
    );
    let id_err = no_id
        .execute_command("echo hi", None, None, false, false)
        .await
        .unwrap_err();
    assert!(matches!(id_err, AgentError::Config(_)));
    assert!(id_err.to_string().contains("CHRONOVM_SANDBOX_ID"));
    assert!(!id_err.to_string().contains("cvm_super_secret_token"));

    let bad = ChronoVmBackend::new(
        Some("http://example.com".into()),
        Some("cvm_super_secret_token".into()),
        Some("sbx-1".into()),
        10,
        1024,
    );
    assert!(!format!("{bad:?}").contains("cvm_super_secret_token"));
    let url_err = bad
        .execute_command("echo hi", None, None, false, false)
        .await
        .unwrap_err();
    assert!(matches!(url_err, AgentError::Config(_)));
    assert!(!url_err.to_string().contains("cvm_super_secret_token"));

    let manager = BackendManager::new(TerminalConfig {
        backend: TerminalBackendType::ChronoVm,
        ..TerminalConfig::default()
    });
    assert_eq!(manager.backend_type(), TerminalBackendType::ChronoVm);
}
