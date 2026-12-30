// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hermes_core::AgentError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::{store_mcp_auth_token, MCP_AUTH_FILENAME};
use super::{
    probe_mcp_http_server_in, probe_mcp_http_server_with_client, probe_mcp_http_server_with_scope,
    ProbeConfigScope,
};

const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEAD_BYTES: usize = 16 * 1024;
const LIVE_ENV_CHILD: &str = "HERMES_TEST_PROBE_LIVE_ENV_CHILD";

struct ProbeEnv {
    // Fields drop in declaration order: restore env vars before releasing the lock.
    _env: crate::test_env_lock::EnvGuard,
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

async fn lock_probe_env() -> ProbeEnv {
    let lock = crate::test_env_lock::lock_async().await;
    let env =
        crate::test_env_lock::EnvGuard::capture(&["HERMES_TEST_PROBE_KEY", "HERMES_TEST_INNER"]);
    std::env::remove_var("HERMES_TEST_INNER");
    std::env::remove_var("HERMES_TEST_PROBE_KEY");
    ProbeEnv {
        _env: env,
        _lock: lock,
    }
}

fn managed_scope(managed: &Path, ignore_user_config: bool) -> ProbeConfigScope {
    ProbeConfigScope {
        ignore_user_config,
        managed_dir_env: Some(managed.as_os_str().to_os_string()),
        managed_scope_dir: Some(managed.to_path_buf()),
    }
}

async fn probe_scoped(
    dir: &Path,
    auth: &Path,
    url: &str,
    allow_auth: bool,
    scope: ProbeConfigScope,
) -> Result<(), AgentError> {
    probe_mcp_http_server_with_scope(dir, auth, "api", url, allow_auth, scope).await
}

async fn probe_api(dir: &Path, auth: &Path, url: &str) -> Result<(), AgentError> {
    probe_scoped(dir, auth, url, true, ProbeConfigScope::isolated()).await
}

async fn write_server_yaml(dir: &Path, file: &str, name: &str, url: &str, headers: &str) {
    let body =
        format!("mcp_servers:\n  - name: {name}\n    url: \"{url}\"\n    headers:\n{headers}");
    tokio::fs::write(dir.join(file), body)
        .await
        .expect("write yaml");
}

async fn spawn_capture() -> (SocketAddr, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let (mut stream, _) = tokio::time::timeout(HEAD_TIMEOUT, listener.accept())
            .await
            .expect("accept timeout")
            .expect("accept");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return String::from_utf8_lossy(&buf[..end + 4]).to_ascii_lowercase();
            }
            assert!(buf.len() < MAX_HEAD_BYTES, "HTTP head too large");
            let n = tokio::time::timeout(HEAD_TIMEOUT, stream.read(&mut chunk))
                .await
                .expect("read timeout")
                .expect("read");
            assert!(n > 0, "EOF before HTTP head end");
            buf.extend_from_slice(&chunk[..n]);
        }
    });
    (addr, task)
}

#[tokio::test]
async fn probe_sends_expanded_headers_and_respects_null_cli_layer() {
    let _env = lock_probe_env().await;
    std::env::set_var("HERMES_TEST_PROBE_KEY", "expanded-val-1");

    let dir = tempfile::tempdir().expect("tempdir");
    let (addr, server) = spawn_capture().await;
    let url = format!("http://{addr}/mcp");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    let hdr = "      x-api-key: \"${HERMES_TEST_PROBE_KEY}\"\n";
    write_server_yaml(dir.path(), "config.yaml", "api", &url, hdr).await;
    tokio::fs::write(dir.path().join("cli-config.yaml"), "mcp_servers: null\n")
        .await
        .expect("write cli-config");
    probe_api(dir.path(), &auth_path, &url)
        .await
        .expect("probe ok");
    let head = server.await.expect("server");
    assert!(head.contains("\r\nx-api-key: expanded-val-1\r\n"), "{head}");
}

#[tokio::test]
async fn probe_supports_cli_override_and_managed_precedence_for_same_url() {
    let dir = tempfile::tempdir().expect("tempdir");
    let managed = dir.path().join("managed");
    tokio::fs::create_dir_all(&managed).await.expect("mkdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    tokio::fs::write(dir.path().join("config.yaml"), "mcp_servers: []\n")
        .await
        .expect("cfg");

    let (addr1, srv1) = spawn_capture().await;
    let url1 = format!("http://{addr1}/mcp");
    let cli_hdr = "      x-layer: from-cli\n";
    write_server_yaml(dir.path(), "cli-config.yaml", "api", &url1, cli_hdr).await;
    probe_api(dir.path(), &auth_path, &url1)
        .await
        .expect("cli layer probe");
    let head1 = srv1.await.expect("srv1");
    assert!(head1.contains("\r\nx-layer: from-cli\r\n"), "{head1}");

    let (addr2, srv2) = spawn_capture().await;
    let url2 = format!("http://{addr2}/mcp");
    write_server_yaml(dir.path(), "cli-config.yaml", "api", &url2, cli_hdr).await;
    let mng_hdr = "      x-layer: from-managed\n";
    write_server_yaml(&managed, "config.yaml", "api", &url2, mng_hdr).await;
    let scope = managed_scope(&managed, false);
    probe_scoped(dir.path(), &auth_path, &url2, true, scope)
        .await
        .expect("managed over cli probe");
    let head2 = srv2.await.expect("srv2");
    assert!(
        head2.contains("\r\nx-layer: from-managed\r\n") && !head2.contains("from-cli"),
        "{head2}"
    );
}

#[tokio::test]
async fn probe_ignore_user_config_withholds_user_headers_and_ignores_bad_yaml() {
    let dir = tempfile::tempdir().expect("tempdir");
    let managed = dir.path().join("managed");
    tokio::fs::create_dir_all(&managed).await.expect("mkdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);

    let (addr1, srv1) = spawn_capture().await;
    let url1 = format!("http://{addr1}/mcp");
    let hdr = "      x-user: withheld\n";
    write_server_yaml(dir.path(), "config.yaml", "api", &url1, hdr).await;
    let scope1 = managed_scope(&managed, true);
    probe_scoped(dir.path(), &auth_path, &url1, true, scope1)
        .await
        .expect("ignore user config probe");
    let head1 = srv1.await.expect("srv1");
    assert!(
        !head1.contains("x-user:") && !head1.contains("withheld"),
        "{head1}"
    );

    let (addr2, srv2) = spawn_capture().await;
    let url2 = format!("http://{addr2}/mcp");
    tokio::fs::write(dir.path().join("config.yaml"), "mcp_servers: [unclosed")
        .await
        .expect("corrupt user yaml");
    let scope2 = managed_scope(&managed, true);
    probe_scoped(dir.path(), &auth_path, &url2, true, scope2)
        .await
        .expect("corrupt user yaml ignored");
    let head2 = srv2.await.expect("srv2");
    assert!(head2.contains("get /mcp "), "{head2}");
}

#[tokio::test]
async fn probe_withholds_headers_for_disabled_and_url_mismatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    let secret = "hdr-secret-guard";
    let hdr = format!("      x-api-key: \"{secret}\"\n");

    let (addr_dis, srv_dis) = spawn_capture().await;
    let url_dis = format!("http://{addr_dis}/mcp");
    write_server_yaml(dir.path(), "config.yaml", "api", &url_dis, &hdr).await;
    store_mcp_auth_token(&auth_path, "api", "oauth-tok-dis", Some(&url_dis)).expect("bind");
    probe_scoped(
        dir.path(),
        &auth_path,
        &url_dis,
        false,
        ProbeConfigScope::isolated(),
    )
    .await
    .expect("disabled probe");
    let seen_dis = srv_dis.await.expect("srv_dis");
    assert!(
        !seen_dis.contains("x-api-key:") && !seen_dis.contains(secret),
        "{seen_dis}"
    );
    assert!(
        !seen_dis.contains("authorization:") && !seen_dis.contains("oauth-tok-dis"),
        "{seen_dis}"
    );

    let (addr_mm, srv_mm) = spawn_capture().await;
    let url_mm = format!("http://{addr_mm}/mcp/");
    let cfg_url = format!("http://{addr_mm}/mcp");
    write_server_yaml(dir.path(), "config.yaml", "api", &cfg_url, &hdr).await;
    probe_api(dir.path(), &auth_path, &url_mm)
        .await
        .expect("mismatch probe");
    let seen_mm = srv_mm.await.expect("srv_mm");
    assert!(
        !seen_mm.contains("x-api-key:") && !seen_mm.contains(secret),
        "{seen_mm}"
    );
}

#[tokio::test]
async fn probe_withholds_headers_for_non_loopback_plain_http() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    let (addr, server) = spawn_capture().await;
    let remote_url = format!("http://remote-mcp.invalid:{}/mcp", addr.port());
    let secret = "remote-hdr-secret";
    let hdr = format!("      x-api-key: \"{secret}\"\n");
    write_server_yaml(dir.path(), "config.yaml", "api", &remote_url, &hdr).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .resolve("remote-mcp.invalid", addr)
        .build()
        .expect("client");
    probe_mcp_http_server_with_client(&client, &auth_path, "api", &remote_url)
        .await
        .expect("remote probe");
    let seen = server.await.expect("server");
    assert!(
        !seen.contains("x-api-key:") && !seen.contains(secret),
        "{seen}"
    );
}

#[tokio::test]
async fn probe_oauth_token_overrides_configured_authorization_without_duplicate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);

    let (addr1, srv1) = spawn_capture().await;
    let url1 = format!("http://{addr1}/mcp");
    let hdr1 = "      authorization: \"Bearer cfg-tok-1\"\n      x-consumer-api-key: \"ck-1\"\n";
    write_server_yaml(dir.path(), "config.yaml", "api", &url1, hdr1).await;
    store_mcp_auth_token(&auth_path, "api", "oauth-tok-1", Some(&url1)).expect("bind");
    probe_api(dir.path(), &auth_path, &url1)
        .await
        .expect("oauth wins");
    let head1 = srv1.await.expect("srv1");
    assert_eq!(head1.matches("\r\nauthorization:").count(), 1, "{head1}");
    assert!(
        head1.contains("\r\nauthorization: bearer oauth-tok-1\r\n"),
        "{head1}"
    );
    assert!(
        !head1.contains("cfg-tok-1") && head1.contains("\r\nx-consumer-api-key: ck-1\r\n"),
        "{head1}"
    );

    let (addr2, srv2) = spawn_capture().await;
    let url2 = format!("http://{addr2}/mcp");
    let hdr2 = "      Authorization: \"Bearer cfg-tok-2\"\n";
    write_server_yaml(dir.path(), "config.yaml", "api", &url2, hdr2).await;
    probe_api(dir.path(), &auth_path, &url2)
        .await
        .expect("cfg auth sent");
    let head2 = srv2.await.expect("srv2");
    assert!(
        head2.contains("\r\nauthorization: bearer cfg-tok-2\r\n"),
        "{head2}"
    );
}

#[tokio::test]
async fn probe_rejects_invalid_reserved_and_duplicate_headers_without_connecting() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    let secret = "sensitive-hdr-leak-check";
    let cases = [
        format!("      \"bad name\": \"{secret}\"\n"),
        format!("      x-key: \"{secret}\\r\\nx-evil: 1\"\n"),
        format!("      host: \"{secret}\"\n"),
        format!("      mcp-session-id: \"{secret}\"\n"),
        format!("      X-Key: \"{secret}\"\n      x-key: \"other\"\n"),
    ];
    for hdr in cases {
        write_server_yaml(dir.path(), "config.yaml", "api", &url, &hdr).await;
        let err = probe_api(dir.path(), &auth_path, &url)
            .await
            .expect_err("invalid header must fail closed");
        assert!(matches!(err, AgentError::Config(_)), "{err}");
        assert!(!err.to_string().contains(secret), "{err}");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "invalid header must not open a socket"
    );
}

#[tokio::test]
async fn probe_rejects_bad_config_and_invalid_bound_token_without_leaking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    let secret = "sensitive-cfg-leak-check";
    let bad_yaml = format!("mcp_servers: [unclosed {secret}");
    tokio::fs::write(dir.path().join("config.yaml"), bad_yaml)
        .await
        .expect("corrupt yaml");
    let err = probe_api(dir.path(), &auth_path, &url)
        .await
        .expect_err("corrupt config must fail closed");
    assert!(
        matches!(err, AgentError::Config(_)) && !err.to_string().contains(secret),
        "{err}"
    );

    let bad_tok = format!("{secret}\r\n");
    let bad_tok_err =
        super::build_probe_header_map(&std::collections::BTreeMap::new(), Some(&bad_tok))
            .expect_err("invalid bound token must fail closed");
    assert!(
        matches!(bad_tok_err, AgentError::Config(_)) && !bad_tok_err.to_string().contains(secret),
        "{bad_tok_err}"
    );

    let cfg = dir.path().join("config.yaml");
    tokio::fs::remove_file(&cfg).await.expect("rm cfg");
    tokio::fs::create_dir(&cfg).await.expect("dir cfg");
    let err = probe_api(dir.path(), &auth_path, &url)
        .await
        .expect_err("unreadable config must fail closed");
    assert!(matches!(err, AgentError::Config(_)), "{err}");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "unreadable config must not open a socket"
    );
}

#[test]
fn build_probe_header_map_marks_values_sensitive() {
    let mut configured = std::collections::BTreeMap::new();
    configured.insert("x-api-key".to_string(), "k1".to_string());
    configured.insert("authorization".to_string(), "Bearer old".to_string());
    let map = super::build_probe_header_map(&configured, Some("tok")).expect("header map");
    assert_eq!(map.len(), 2, "expected 2 merged probe headers");
    assert!(
        map.values().all(reqwest::header::HeaderValue::is_sensitive),
        "all built probe header values must be marked sensitive"
    );
    assert_eq!(
        map["authorization"], "Bearer tok",
        "bound OAuth token must override configured Authorization"
    );
}

#[tokio::test]
async fn probe_reads_gateway_json_and_ignores_unrelated_yaml_fields() {
    let _env = lock_probe_env().await;
    std::env::set_var("HERMES_TEST_PROBE_KEY", "expanded-val");
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);

    let (addr1, srv1) = spawn_capture().await;
    let url1 = format!("http://{addr1}/mcp");
    let gw = serde_json::json!({
        "mcp_servers": [{ "name": "api", "url": url1, "headers": { "x-json": "${HERMES_TEST_PROBE_KEY}" } }]
    });
    tokio::fs::write(dir.path().join("gateway.json"), gw.to_string())
        .await
        .expect("gateway.json");
    tokio::fs::write(dir.path().join("config.yaml"), "model: other\n")
        .await
        .expect("config.yaml");
    tokio::fs::write(dir.path().join("cli-config.yaml"), "~\n")
        .await
        .expect("cli-config.yaml");
    probe_api(dir.path(), &auth_path, &url1)
        .await
        .expect("gateway.json probe");
    let head1 = srv1.await.expect("srv1");
    assert!(
        head1.contains("\r\nx-json: ${hermes_test_probe_key}\r\n"),
        "{head1}"
    );

    let (addr2, srv2) = spawn_capture().await;
    let url2 = format!("http://{addr2}/mcp");
    let yaml = format!(
        "unrelated_invalid_key: true\nmcp_servers:\n  - name: api\n    url: \"{url2}\"\n    headers:\n      x-yaml: \"${{HERMES_TEST_PROBE_KEY}}\"\n"
    );
    tokio::fs::write(dir.path().join("config.yaml"), yaml)
        .await
        .expect("override yaml");
    probe_api(dir.path(), &auth_path, &url2)
        .await
        .expect("yaml override");
    let head2 = srv2.await.expect("srv2");
    assert!(head2.contains("\r\nx-yaml: expanded-val\r\n"), "{head2}");
    assert!(!head2.contains("x-json:"), "{head2}");
}

#[tokio::test]
async fn probe_managed_layer_supports_merge_keys_without_double_expansion() {
    let _env = lock_probe_env().await;
    std::env::set_var("HERMES_TEST_PROBE_KEY", "${HERMES_TEST_INNER}");
    std::env::set_var("HERMES_TEST_INNER", "must-not-expand");
    let dir = tempfile::tempdir().expect("tempdir");
    let managed = dir.path().join("managed");
    tokio::fs::create_dir_all(&managed).await.expect("mkdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);

    let (addr, srv) = spawn_capture().await;
    let url = format!("http://{addr}/mcp");
    let managed_yaml = format!(
        "base: &base\n  headers:\n    x-layer: \"${{HERMES_TEST_PROBE_KEY}}\"\nmcp_servers:\n  - name: api\n    url: \"{url}\"\n    <<: *base\n"
    );
    tokio::fs::write(managed.join("config.yaml"), managed_yaml)
        .await
        .expect("managed yaml");
    let scope1 = managed_scope(&managed, false);
    probe_scoped(dir.path(), &auth_path, &url, true, scope1)
        .await
        .expect("managed probe");
    let head = srv.await.expect("srv");
    assert!(
        head.contains("\r\nx-layer: ${hermes_test_inner}\r\n") && !head.contains("must-not-expand"),
        "{head}"
    );

    let (addr2, srv2) = spawn_capture().await;
    let url2 = format!("http://{addr2}/mcp");
    let hdr = "      x-user: from-user\n";
    write_server_yaml(dir.path(), "config.yaml", "api", &url2, hdr).await;
    tokio::fs::write(managed.join("config.yaml"), "  \n")
        .await
        .expect("empty managed");
    let scope2 = managed_scope(&managed, false);
    probe_scoped(dir.path(), &auth_path, &url2, true, scope2)
        .await
        .expect("empty managed keeps user");
    let head2 = srv2.await.expect("srv2");
    assert!(head2.contains("\r\nx-user: from-user\r\n"), "{head2}");
}

#[tokio::test]
async fn probe_rejects_bad_managed_dir_states() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    let file_path = dir.path().join("not-a-dir");
    tokio::fs::write(&file_path, "x").await.expect("file");
    let env_scope = |p: PathBuf| ProbeConfigScope {
        ignore_user_config: false,
        managed_dir_env: Some(p.into_os_string()),
        managed_scope_dir: None,
    };
    let ok_dirs = [
        PathBuf::from(""),
        dir.path().join("missing").join("nested"),
        PathBuf::from("nonexistent-rel-managed-dir-1633"),
    ];
    for ok_dir in ok_dirs {
        let (addr, srv) = spawn_capture().await;
        let url = format!("http://{addr}/mcp");
        probe_scoped(dir.path(), &auth_path, &url, true, env_scope(ok_dir))
            .await
            .expect("empty or missing managed dir allowed");
        let _ = srv.await.expect("srv");
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    for bad_dir in [
        file_path.clone(),
        file_path.join("child"),
        PathBuf::from("x".repeat(300)),
    ] {
        let err = probe_scoped(dir.path(), &auth_path, &url, true, env_scope(bad_dir))
            .await
            .expect_err("bad managed dir must fail closed");
        assert!(matches!(err, AgentError::Config(_)), "{err}");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "bad managed dir must not open a socket"
    );
}

#[tokio::test]
async fn probe_allows_empty_or_null_gateway_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    for ok_json in ["{}", r#"{"mcp_servers":null}"#] {
        let (addr, srv) = spawn_capture().await;
        let url = format!("http://{addr}/mcp");
        tokio::fs::write(dir.path().join("gateway.json"), ok_json)
            .await
            .expect("ok json");
        probe_api(dir.path(), &auth_path, &url)
            .await
            .expect("empty or null json ok");
        let _ = srv.await.expect("srv");
    }
}

#[tokio::test]
async fn probe_rejects_bad_json_yaml_and_managed_documents() {
    let dir = tempfile::tempdir().expect("tempdir");
    let managed = dir.path().join("managed");
    tokio::fs::create_dir_all(&managed).await.expect("mkdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    for (file, body) in [
        ("gateway.json", "{"),
        ("gateway.json", "[]"),
        ("gateway.json", r#"{"mcp_servers":"bad"}"#),
        ("config.yaml", "- a list\n"),
        ("config.yaml", "mcp_servers: \"bad\"\n"),
    ] {
        tokio::fs::write(dir.path().join("gateway.json"), "{}")
            .await
            .expect("reset");
        tokio::fs::write(dir.path().join(file), body)
            .await
            .expect("write bad");
        let err = probe_api(dir.path(), &auth_path, &url)
            .await
            .expect_err("bad config must fail closed");
        assert!(matches!(err, AgentError::Config(_)), "{file}: {body}");
    }
    tokio::fs::remove_file(dir.path().join("config.yaml"))
        .await
        .expect("rm cfg");
    for body in ["mcp_servers: [unclosed", "mcp_servers: \"bad\"\n"] {
        tokio::fs::write(managed.join("config.yaml"), body)
            .await
            .expect("bad managed");
        let scope = managed_scope(&managed, false);
        let err = probe_scoped(dir.path(), &auth_path, &url, true, scope)
            .await
            .expect_err("bad managed config must fail closed");
        assert!(matches!(err, AgentError::Config(_)), "{body}");
    }
}

async fn run_probe_live_env_child() {
    let dir = tempfile::tempdir().expect("tempdir");
    let empty_managed = tempfile::tempdir().expect("empty managed");
    let managed = dir.path().join("managed");
    tokio::fs::create_dir_all(&managed).await.expect("mkdir");
    let auth_path = dir.path().join(MCP_AUTH_FILENAME);

    std::env::set_var("HERMES_MANAGED_DIR", empty_managed.path());
    std::env::set_var("HERMES_IGNORE_USER_CONFIG", "1");
    let (addr1, srv1) = spawn_capture().await;
    let url1 = format!("http://{addr1}/mcp");
    let user_hdr = "      x-user: withheld\n";
    write_server_yaml(dir.path(), "config.yaml", "api", &url1, user_hdr).await;
    probe_mcp_http_server_in(dir.path(), &auth_path, "api", &url1, true)
        .await
        .expect("ignore user live env");
    let head1 = srv1.await.expect("srv1");
    assert!(!head1.contains("x-user:"), "{head1}");

    std::env::remove_var("HERMES_IGNORE_USER_CONFIG");
    std::env::set_var("HERMES_MANAGED_DIR", &managed);
    let (addr2, srv2) = spawn_capture().await;
    let url2 = format!("http://{addr2}/mcp");
    let cli_hdr = "      x-layer: from-cli\n";
    let mng_hdr = "      x-layer: from-managed\n";
    write_server_yaml(dir.path(), "cli-config.yaml", "api", &url2, cli_hdr).await;
    write_server_yaml(&managed, "config.yaml", "api", &url2, mng_hdr).await;
    probe_mcp_http_server_in(dir.path(), &auth_path, "api", &url2, true)
        .await
        .expect("managed over cli live env");
    let head2 = srv2.await.expect("srv2");
    assert!(
        head2.contains("\r\nx-layer: from-managed\r\n") && !head2.contains("from-cli"),
        "{head2}"
    );

    let file_path = dir.path().join("not-a-dir");
    tokio::fs::write(&file_path, "x").await.expect("file");
    std::env::set_var("HERMES_MANAGED_DIR", &file_path);
    let err = probe_mcp_http_server_in(dir.path(), &auth_path, "api", &url2, true)
        .await
        .expect_err("bad managed dir live env must fail closed");
    assert!(matches!(err, AgentError::Config(_)), "{err}");
}

#[tokio::test]
async fn probe_live_env_reads_managed_dir_and_ignore_user_config() {
    if std::env::var_os(LIVE_ENV_CHILD).is_some() {
        run_probe_live_env_child().await;
        return;
    }
    let module = module_path!().split_once("::").expect("mod").1;
    let filter = format!("{module}::probe_live_env_reads_managed_dir_and_ignore_user_config");
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["--exact", &filter, "--test-threads=1", "--nocapture"])
            .kill_on_drop(true)
            .env(LIVE_ENV_CHILD, "1")
            .output(),
    )
    .await
    .expect("child test timeout")
    .expect("spawn child test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "{stdout}{stderr}"
    );
}

#[test]
fn extract_probe_bound_token_handles_bound_refused_and_error() {
    use super::super::McpAuthLookup;
    assert_eq!(
        super::extract_probe_bound_token(
            "api",
            Ok(McpAuthLookup::Bound {
                token: "tok".into(),
                server_url: "https://example.invalid/mcp".into(),
            })
        ),
        Some("tok".into()),
        "bound lookup must return token"
    );
    assert_eq!(
        super::extract_probe_bound_token("api", Ok(McpAuthLookup::Missing)),
        None,
        "missing lookup must return None"
    );
    assert_eq!(
        super::extract_probe_bound_token("api", Ok(McpAuthLookup::UnboundLegacy)),
        None,
        "unbound legacy lookup must return None"
    );
    assert_eq!(
        super::extract_probe_bound_token("api", Err(AgentError::Config("bad".into()))),
        None,
        "error lookup must return None"
    );
}
