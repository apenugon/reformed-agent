// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::future::BoxFuture;
use hermes_core::{CacheControl, CacheType, FunctionCall, Message, MessageRole, ToolCall};
use hermes_intelligence::redact_sensitive_text;
use serde_json::{json, Value};

use super::redaction::{redact_memory_text, redact_memory_value, serialize_and_redact_messages};
use super::{MemoryManager, MemoryProviderPlugin};
use crate::honcho_provider::{HonchoConfig, HonchoProvider};
use crate::memory_plugins::byterover::ByteRoverPlugin;
use crate::memory_plugins::contextlattice::ContextLatticeMemoryPlugin;
use crate::memory_plugins::hindsight::HindsightPlugin;
use crate::memory_plugins::holographic::HolographicMemoryPlugin;
use crate::memory_plugins::honcho::HonchoMemoryPlugin;
use crate::memory_plugins::mem0::Mem0MemoryPlugin;
use crate::memory_plugins::openviking::OpenVikingMemoryPlugin;
use crate::memory_plugins::retaindb::RetainDbMemoryPlugin;
use crate::memory_plugins::supermemory::SupermemoryMemoryPlugin;

const FAKE_SECRET: &str = "sk-test-secret-token-123456";

fn assert_redacted(text: &str) {
    assert!(!text.contains(FAKE_SECRET), "raw secret leaked: {text}");
    assert!(
        !text.contains("secret-token"),
        "secret substring leaked: {text}"
    );
}

type RecordedTurn = (String, String, String, Vec<Value>);

#[derive(Default)]
struct CaptureLog {
    turns: Mutex<Vec<RecordedTurn>>,
    session_ends: Mutex<Vec<Vec<Value>>>,
    pre_compresses: Mutex<Vec<Vec<Value>>>,
}

#[derive(Clone, Copy)]
enum ConsumptionMode {
    None,
    AllViaDefault,
    SessionEndOnly,
    PreCompressOnly,
}

struct ConfigurableProvider {
    name: &'static str,
    mode: ConsumptionMode,
    use_prepare: bool,
    pre_compress_reply: &'static str,
    log: Arc<CaptureLog>,
}

impl ConfigurableProvider {
    fn new(name: &'static str, mode: ConsumptionMode) -> (Arc<Self>, Arc<CaptureLog>) {
        let log = Arc::new(CaptureLog::default());
        let provider = Arc::new(Self {
            name,
            mode,
            use_prepare: false,
            pre_compress_reply: "",
            log: Arc::clone(&log),
        });
        (provider, log)
    }

    fn with_prepare(name: &'static str, mode: ConsumptionMode) -> (Arc<Self>, Arc<CaptureLog>) {
        let log = Arc::new(CaptureLog::default());
        let provider = Arc::new(Self {
            name,
            mode,
            use_prepare: true,
            pre_compress_reply: "",
            log: Arc::clone(&log),
        });
        (provider, log)
    }

    fn with_pre_compress_reply(
        name: &'static str,
        mode: ConsumptionMode,
        reply: &'static str,
    ) -> (Arc<Self>, Arc<CaptureLog>) {
        let log = Arc::new(CaptureLog::default());
        let provider = Arc::new(Self {
            name,
            mode,
            use_prepare: false,
            pre_compress_reply: reply,
            log: Arc::clone(&log),
        });
        (provider, log)
    }
}

impl MemoryProviderPlugin for ConfigurableProvider {
    fn name(&self) -> &str {
        self.name
    }

    fn consumes_messages(&self) -> bool {
        matches!(self.mode, ConsumptionMode::AllViaDefault)
    }

    fn consumes_session_end_messages(&self) -> bool {
        match self.mode {
            ConsumptionMode::SessionEndOnly | ConsumptionMode::AllViaDefault => true,
            ConsumptionMode::None | ConsumptionMode::PreCompressOnly => false,
        }
    }

    fn consumes_pre_compress_messages(&self) -> bool {
        match self.mode {
            ConsumptionMode::PreCompressOnly | ConsumptionMode::AllViaDefault => true,
            ConsumptionMode::None | ConsumptionMode::SessionEndOnly => false,
        }
    }

    fn sync_turn_with_messages(
        &self,
        user_content: &str,
        assistant_content: &str,
        session_id: &str,
        messages: &[Value],
    ) {
        self.log.turns.lock().expect("turns lock").push((
            user_content.to_string(),
            assistant_content.to_string(),
            session_id.to_string(),
            messages.to_vec(),
        ));
    }

    fn on_session_end(&self, messages: &[Value]) {
        self.log
            .session_ends
            .lock()
            .expect("session_ends lock")
            .push(messages.to_vec());
    }

    fn prepare_session_end(&self, messages: &[Value]) -> Option<BoxFuture<'static, ()>> {
        if !self.use_prepare {
            return None;
        }
        let log = Arc::clone(&self.log);
        let snapshot = messages.to_vec();
        Some(Box::pin(async move {
            log.session_ends
                .lock()
                .expect("session_ends lock")
                .push(snapshot);
        }))
    }

    fn on_pre_compress(&self, messages: &[Value]) -> String {
        self.log
            .pre_compresses
            .lock()
            .expect("pre_compresses lock")
            .push(messages.to_vec());
        self.pre_compress_reply.to_string()
    }
}

struct DefaultSyncTurnProvider;

impl MemoryProviderPlugin for DefaultSyncTurnProvider {
    fn name(&self) -> &str {
        "default-custom"
    }
}

struct OptOutSyncTurnProvider {
    turns: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl MemoryProviderPlugin for OptOutSyncTurnProvider {
    fn name(&self) -> &str {
        "builtin"
    }

    fn consumes_messages(&self) -> bool {
        false
    }

    fn sync_turn(&self, user_content: &str, assistant_content: &str, session_id: &str) {
        self.turns.lock().expect("turns lock").push((
            user_content.to_string(),
            assistant_content.to_string(),
            session_id.to_string(),
        ));
    }
}

fn reference_redact_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_sensitive_text(text)),
        Value::Array(items) => Value::Array(items.iter().map(reference_redact_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), reference_redact_value(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn build_session_messages(count: usize, inject_secret: bool) -> Vec<Message> {
    let mut messages = Vec::with_capacity(count);
    messages.push(Message::system("You are a helpful coding assistant."));
    for i in 1..count {
        match i % 4 {
            1 => {
                let text = if inject_secret && i == 1 {
                    format!("Turn {i}: rotate api_key={FAKE_SECRET}")
                } else {
                    format!("Turn {i}: inspect src/module_{i}.rs")
                };
                messages.push(Message::user(text));
            }
            2 => {
                let args = if inject_secret && i == 2 {
                    json!({"cmd": format!("echo {FAKE_SECRET}")}).to_string()
                } else {
                    format!("{{\"path\":\"src/module_{i}.rs\"}}")
                };
                messages.push(Message::assistant_with_tool_calls(
                    Some(format!("Checking module_{i}")),
                    vec![ToolCall {
                        id: format!("call_{i}"),
                        function: FunctionCall {
                            name: "read_file".to_string(),
                            arguments: args,
                        },
                        extra_content: None,
                    }],
                ));
            }
            3 => {
                let output = if inject_secret && i == 3 {
                    format!("found token={FAKE_SECRET}")
                } else {
                    format!("ok module_{i}")
                };
                messages.push(Message::tool_result_with_name(
                    format!("call_{}", i - 1),
                    "read_file",
                    output,
                ));
            }
            _ => messages.push(Message::assistant(format!("Module {i} looks clean."))),
        }
    }
    messages
}

fn build_rich_test_messages() -> Vec<Message> {
    let secret_call_id = format!("call:{FAKE_SECRET}");
    let secret_tool_name = format!("tool:{FAKE_SECRET}");
    vec![
        Message {
            role: MessageRole::System,
            content: Some(String::new()),
            tool_calls: None,
            tool_call_id: None,
            name: None,
            reasoning_content: None,
            anthropic_content_blocks: None,
            cache_control: Some(CacheControl {
                cache_type: CacheType::Ephemeral,
            }),
        },
        Message {
            role: MessageRole::User,
            content: Some(format!("use token={FAKE_SECRET}")),
            tool_calls: None,
            tool_call_id: None,
            name: Some("alice".to_string()),
            reasoning_content: None,
            anthropic_content_blocks: Some(vec![
                json!({"type": "text", "text": format!("block api_key={FAKE_SECRET}")}),
                json!({"role": "assistant", "cache_type": "persistent"}),
            ]),
            cache_control: Some(CacheControl {
                cache_type: CacheType::Persistent,
            }),
        },
        Message {
            role: MessageRole::Assistant,
            content: None,
            tool_calls: Some(vec![
                ToolCall {
                    id: String::new(),
                    function: FunctionCall {
                        name: "read_file".to_string(),
                        arguments: String::new(),
                    },
                    extra_content: None,
                },
                ToolCall {
                    id: secret_call_id.clone(),
                    function: FunctionCall {
                        name: secret_tool_name.clone(),
                        arguments: json!({"cmd": format!("echo {FAKE_SECRET}")}).to_string(),
                    },
                    extra_content: Some(json!({
                        "role": "tool",
                        "cache_type": "ephemeral",
                        "nested": format!("bearer {FAKE_SECRET}"),
                    })),
                },
            ]),
            tool_call_id: None,
            name: None,
            reasoning_content: Some(format!("thinking about {FAKE_SECRET}")),
            anthropic_content_blocks: None,
            cache_control: None,
        },
        Message::tool_result_with_name(
            secret_call_id,
            secret_tool_name,
            format!("output {FAKE_SECRET}"),
        ),
        Message::tool_result_with_name("call_repeat", "read_file", "clean result"),
        Message::tool_result_with_name("call_repeat", "read_file", "second clean result"),
    ]
}

fn read_http_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf);
                if let Some(header_end) = text.find("\r\n\r\n") {
                    let content_len = text[..header_end]
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= header_end + 4 + content_len {
                        break;
                    }
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn spawn_mock_openviking_server() -> (String, Arc<Mutex<Vec<String>>>, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let endpoint = format!("http://{}", listener.local_addr().expect("local addr"));
    listener
        .set_nonblocking(true)
        .expect("set listener nonblocking");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let reqs_bg = Arc::clone(&requests);
    let stop_bg = Arc::clone(&stop);

    std::thread::spawn(move || {
        while !stop_bg.load(AtomicOrdering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let raw = read_http_request(&mut stream);
                    reqs_bg.lock().expect("reqs lock").push(raw);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                    let _ = stream.flush();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (endpoint, requests, stop)
}

#[test]
fn bundled_plugins_declare_exact_message_consumption() {
    let openviking = OpenVikingMemoryPlugin::new();
    assert!(openviking.consumes_messages());
    assert!(openviking.consumes_turn_messages());
    assert!(!openviking.consumes_session_end_messages());
    assert!(!openviking.consumes_pre_compress_messages());

    let supermemory = SupermemoryMemoryPlugin::new();
    assert!(!supermemory.consumes_messages());
    assert!(!supermemory.consumes_turn_messages());
    assert!(supermemory.consumes_session_end_messages());
    assert!(!supermemory.consumes_pre_compress_messages());

    let byterover = ByteRoverPlugin::new();
    assert!(!byterover.consumes_messages());
    assert!(!byterover.consumes_turn_messages());
    assert!(!byterover.consumes_session_end_messages());
    assert!(byterover.consumes_pre_compress_messages());

    let honcho_direct = HonchoProvider::new(HonchoConfig {
        api_key: String::new(),
        app_id: "test-app".to_string(),
        base_url: None,
        auto_sync: false,
        prefetch: false,
    });
    let non_consumers: Vec<Box<dyn MemoryProviderPlugin>> = vec![
        Box::new(HonchoMemoryPlugin::new()),
        Box::new(honcho_direct),
        Box::new(HindsightPlugin::new()),
        Box::new(HolographicMemoryPlugin::new()),
        Box::new(Mem0MemoryPlugin::new()),
        Box::new(RetainDbMemoryPlugin::new()),
        Box::new(ContextLatticeMemoryPlugin::new()),
        Box::new(OptOutSyncTurnProvider {
            turns: Arc::new(Mutex::new(Vec::new())),
        }),
    ];
    for provider in &non_consumers {
        let name = provider.name();
        assert!(!provider.consumes_messages(), "{name}");
        assert!(!provider.consumes_turn_messages(), "{name}");
        assert!(!provider.consumes_session_end_messages(), "{name}");
        assert!(!provider.consumes_pre_compress_messages(), "{name}");
    }

    let default_custom = DefaultSyncTurnProvider;
    assert!(default_custom.consumes_messages());
    assert!(default_custom.consumes_turn_messages());
    assert!(default_custom.consumes_session_end_messages());
    assert!(default_custom.consumes_pre_compress_messages());

    let (all_consumer, _) = ConfigurableProvider::new("all", ConsumptionMode::AllViaDefault);
    assert!(all_consumer.consumes_messages());
    assert!(all_consumer.consumes_turn_messages());
    assert!(all_consumer.consumes_session_end_messages());
    assert!(all_consumer.consumes_pre_compress_messages());
}

#[test]
fn empty_manager_skips_all_message_hooks_cleanly() {
    let mm = MemoryManager::new();
    let msgs = build_session_messages(10, true);
    mm.sync_all_with_messages("user", "assistant", "sess-empty", &msgs);
    mm.on_session_end(&[json!({"role": "user", "content": FAKE_SECRET})]);
    assert!(mm
        .on_pre_compress(&[json!({"role": "user", "content": FAKE_SECRET})])
        .is_empty());

    let shared = Arc::new(Mutex::new(mm));
    assert!(MemoryManager::session_end_tasks(&shared, &msgs).is_empty());
}

#[tokio::test]
async fn non_consuming_providers_receive_redacted_text_and_empty_messages() {
    let default_turns = Arc::new(Mutex::new(Vec::new()));
    let (hook_provider, log) = ConfigurableProvider::with_pre_compress_reply(
        "non-consumer",
        ConsumptionMode::None,
        "remember token=sk-test-secret-token-123456",
    );

    let mut mm = MemoryManager::new();
    mm.add_provider(Arc::new(OptOutSyncTurnProvider {
        turns: Arc::clone(&default_turns),
    }));
    mm.add_provider(hook_provider);

    let msgs = build_session_messages(12, true);
    mm.sync_all_with_messages(
        &format!("check api_key={FAKE_SECRET}"),
        &format!("reply bearer {FAKE_SECRET}"),
        "sess-1",
        &msgs,
    );

    {
        let default_seen = default_turns.lock().expect("default turns");
        assert_eq!(default_seen.len(), 1);
        assert_redacted(&default_seen[0].0);
        assert_redacted(&default_seen[0].1);
        assert_eq!(default_seen[0].2, "sess-1");
    }

    {
        let hook_turns = log.turns.lock().expect("hook turns");
        assert_eq!(hook_turns.len(), 1);
        assert_redacted(&hook_turns[0].0);
        assert_redacted(&hook_turns[0].1);
        assert!(hook_turns[0].3.is_empty());
    }

    mm.on_session_end(&[json!({"role": "user", "content": FAKE_SECRET})]);
    let note = mm.on_pre_compress(&[json!({"role": "user", "content": FAKE_SECRET})]);
    assert_redacted(&note);
    assert!(log.session_ends.lock().expect("ends")[0].is_empty());
    assert!(log.pre_compresses.lock().expect("compress")[0].is_empty());

    let shared = Arc::new(Mutex::new(mm));
    let tasks = MemoryManager::session_end_tasks(&shared, &msgs);
    assert_eq!(tasks.len(), 2);
    for task in tasks {
        task.await;
    }
    let ends = log.session_ends.lock().expect("ends");
    assert_eq!(ends.len(), 2);
    assert!(ends[1].is_empty());
}

#[tokio::test]
async fn mixed_providers_route_redacted_messages_only_to_consumers() {
    let (none_p, none_log) = ConfigurableProvider::new("none", ConsumptionMode::None);
    let (all_p, all_log) = ConfigurableProvider::new("all", ConsumptionMode::AllViaDefault);
    let (end_p, end_log) =
        ConfigurableProvider::with_prepare("end-only", ConsumptionMode::SessionEndOnly);
    let (compress_p, compress_log) =
        ConfigurableProvider::new("compress-only", ConsumptionMode::PreCompressOnly);

    let mut mm = MemoryManager::new();
    mm.add_provider(none_p);
    mm.add_provider(all_p);
    mm.add_provider(end_p);
    mm.add_provider(compress_p);

    let msgs = build_session_messages(8, true);
    mm.sync_all_with_messages("user", "assistant", "sess-mix", &msgs);
    assert!(none_log.turns.lock().expect("none")[0].3.is_empty());
    assert!(end_log.turns.lock().expect("end")[0].3.is_empty());
    assert!(compress_log.turns.lock().expect("compress")[0].3.is_empty());
    {
        let all_turns = all_log.turns.lock().expect("all");
        let all_turn_msgs = &all_turns[0].3;
        assert_eq!(all_turn_msgs.len(), msgs.len());
        assert_redacted(&serde_json::to_string(all_turn_msgs).expect("json"));
    }

    let raw_values = vec![json!({"role": "user", "content": format!("api_key={FAKE_SECRET}")})];
    mm.on_session_end(&raw_values);
    assert!(none_log.session_ends.lock().expect("none")[0].is_empty());
    assert!(compress_log.session_ends.lock().expect("compress")[0].is_empty());
    assert_eq!(all_log.session_ends.lock().expect("all")[0].len(), 1);
    assert_eq!(end_log.session_ends.lock().expect("end")[0].len(), 1);
    assert_redacted(&end_log.session_ends.lock().expect("end")[0][0].to_string());

    let _ = mm.on_pre_compress(&raw_values);
    assert!(none_log.pre_compresses.lock().expect("none")[0].is_empty());
    assert!(end_log.pre_compresses.lock().expect("end")[0].is_empty());
    assert_eq!(all_log.pre_compresses.lock().expect("all")[0].len(), 1);
    assert_eq!(
        compress_log.pre_compresses.lock().expect("compress")[0].len(),
        1
    );
    assert_redacted(&compress_log.pre_compresses.lock().expect("compress")[0][0].to_string());

    let shared = Arc::new(Mutex::new(mm));
    for task in MemoryManager::session_end_tasks(&shared, &msgs) {
        task.await;
    }
    assert!(none_log.session_ends.lock().expect("none")[1].is_empty());
    assert!(compress_log.session_ends.lock().expect("compress")[1].is_empty());
    assert_eq!(
        all_log.session_ends.lock().expect("all")[1].len(),
        msgs.len()
    );
    assert_eq!(
        end_log.session_ends.lock().expect("end")[1].len(),
        msgs.len()
    );
    assert_redacted(
        &serde_json::to_string(&end_log.session_ends.lock().expect("end")[1]).expect("json"),
    );
}

#[test]
fn serialize_and_redact_messages_matches_full_value_redaction_for_every_field() {
    assert!(serialize_and_redact_messages(&[]).is_empty());
    assert_eq!(redact_memory_text(""), "");

    let rich_messages = build_rich_test_messages();
    let actual = serialize_and_redact_messages(&rich_messages);
    let expected: Vec<Value> = rich_messages
        .iter()
        .map(|msg| reference_redact_value(&serde_json::to_value(msg).expect("serialize")))
        .collect();
    assert_eq!(actual, expected);
    assert_redacted(&serde_json::to_string(&actual).expect("serialize actual"));

    // Adversarial JSON values placed under metadata keys must still be redacted.
    let adversarial = json!({
        "role": format!("api_key={FAKE_SECRET}"),
        "cache_type": format!("token={FAKE_SECRET}"),
        "valid_role": "user",
        "nested": {"role": "user", "cache_type": "ephemeral", "empty": ""},
    });
    assert_eq!(
        redact_memory_value(&adversarial),
        reference_redact_value(&adversarial)
    );
    assert_redacted(&redact_memory_value(&adversarial).to_string());
}

struct EnvVarGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn remove(key: &'static str) -> Self {
        let prev = std::env::var_os(key);
        std::env::remove_var(key);
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(prev) = &self.prev {
            std::env::set_var(self.key, prev);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

#[test]
fn openviking_receives_redacted_messages_through_memory_manager() {
    let _env_guard = crate::memory_plugins::TEST_ENV_LOCK
        .lock()
        .expect("env lock");
    let _endpoint_guard = EnvVarGuard::remove("OPENVIKING_ENDPOINT");
    let _drain_guard = EnvVarGuard::remove("OPENVIKING_SESSION_DRAIN_TIMEOUT_MS");

    let (endpoint, requests, stop) = spawn_mock_openviking_server();
    let home = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        home.path().join("openviking.json"),
        json!({"endpoint": endpoint}).to_string(),
    )
    .expect("write openviking.json");

    let mut mm = MemoryManager::new();
    mm.add_provider(Arc::new(OpenVikingMemoryPlugin::new()));
    mm.initialize_all("ov-sess", home.path().to_str().expect("utf8 path"));

    let msgs = vec![
        Message::user(format!("run with api_key={FAKE_SECRET}")),
        Message::assistant_with_tool_calls(
            Some("running tool".to_string()),
            vec![ToolCall {
                id: "call_ov_1".to_string(),
                function: FunctionCall {
                    name: "terminal".to_string(),
                    arguments: json!({"cmd": format!("echo {FAKE_SECRET}")}).to_string(),
                },
                extra_content: None,
            }],
        ),
        Message::tool_result_with_name("call_ov_1", "terminal", format!("out={FAKE_SECRET}")),
        Message::assistant("done running tool"),
    ];
    mm.sync_all_with_messages(
        &format!("run with api_key={FAKE_SECRET}"),
        "done running tool",
        "ov-sess",
        &msgs,
    );

    let shared = Arc::new(Mutex::new(mm));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        for task in MemoryManager::session_end_tasks(&shared, &msgs) {
            task.await;
        }
    });
    drop(rt);
    shared.lock().expect("mm lock").shutdown_all();
    stop.store(true, AtomicOrdering::Relaxed);

    let seen = requests.lock().expect("reqs lock");
    let batch_req = seen
        .iter()
        .find(|req| req.contains("/api/v1/sessions/ov-sess/messages/batch"))
        .expect("OpenViking should upload structured messages batch");
    assert!(
        batch_req.contains("call_ov_1"),
        "expected tool call id in batch request, got: {batch_req}"
    );
    assert_redacted(batch_req);
    assert!(
        seen.iter()
            .any(|req| req.contains("/api/v1/sessions/ov-sess/commit")),
        "OpenViking session commit should run via session_end_tasks"
    );
}

#[test]
fn huge_sessions_periodic_flushes_non_consuming_and_consuming() {
    for &size in &[10usize, 100, 500, 2000] {
        let msgs = build_session_messages(size, true);

        let (noop, noop_log) = ConfigurableProvider::new("noop", ConsumptionMode::None);
        let mut mm_noop = MemoryManager::new();
        mm_noop.add_provider(noop);

        for turn in (5..=15).step_by(5) {
            mm_noop.sync_all_with_messages(
                &format!("turn {turn} user"),
                &format!("turn {turn} assistant"),
                "huge-noop",
                &msgs,
            );
        }
        let noop_turns = noop_log.turns.lock().expect("noop turns");
        assert_eq!(noop_turns.len(), 3);
        assert!(noop_turns.iter().all(|entry| entry.3.is_empty()));

        let (consumer, consumer_log) =
            ConfigurableProvider::new("consumer", ConsumptionMode::AllViaDefault);
        let mut mm_consumer = MemoryManager::new();
        mm_consumer.add_provider(consumer);
        mm_consumer.sync_all_with_messages(
            "huge turn user",
            "huge turn assistant",
            "huge-consumer",
            &msgs,
        );
        let consumer_turns = consumer_log.turns.lock().expect("consumer turns");
        assert_eq!(consumer_turns.len(), 1);
        assert_eq!(consumer_turns[0].3.len(), size);
        assert_redacted(&consumer_turns[0].3[1].to_string());
    }
}

#[tokio::test]
async fn huge_session_end_abort_and_stale_generation_teardown() {
    let huge_msgs = build_session_messages(2000, true);
    let (legacy, legacy_log) =
        ConfigurableProvider::new("legacy-end", ConsumptionMode::SessionEndOnly);
    let (prepared, prepared_log) =
        ConfigurableProvider::with_prepare("prepared-end", ConsumptionMode::SessionEndOnly);
    let mut mm = MemoryManager::new();
    mm.add_provider(legacy);
    mm.add_provider(prepared);
    let shared = Arc::new(Mutex::new(mm));

    // Dropping pending session-end futures (abort) leaves manager unpoisoned.
    let aborted = MemoryManager::session_end_tasks(&shared, &huge_msgs);
    assert_eq!(aborted.len(), 2);
    drop(aborted);
    assert!(!shared.is_poisoned());

    // Switching sessions before awaiting: prepared hook retains its redacted
    // snapshot, while legacy hook skips the stale generation cleanly.
    let tasks = MemoryManager::session_end_tasks(&shared, &huge_msgs);
    shared
        .lock()
        .expect("mm lock")
        .on_session_switch("next-session", "old-session", true);
    for task in tasks {
        task.await;
    }
    assert!(legacy_log.session_ends.lock().expect("legacy").is_empty());
    let prepared_ends = prepared_log.session_ends.lock().expect("prepared");
    assert_eq!(prepared_ends.len(), 1);
    assert_eq!(prepared_ends[0].len(), 2000);
    assert_redacted(&prepared_ends[0][1].to_string());
}
