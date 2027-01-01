// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

fn params_obj(params: &Option<Value>) -> Option<&serde_json::Map<String, Value>> {
    params.as_ref()?.as_object()
}

fn param_str<'a>(p: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    p.get(key)?.as_str()
}

fn param_str_any<'a>(p: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| param_str(p, key))
}

fn context_usage_percent(used: u64, size: u64) -> f64 {
    if size == 0 {
        0.0
    } else {
        (used as f64 / size as f64) * 100.0
    }
}

fn param_value_as_string(p: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    let value = p.get(key)?;
    if let Some(s) = value.as_str() {
        Some(s.to_string())
    } else {
        Some(value.to_string())
    }
}

fn param_value_as_string_any(p: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| param_value_as_string(p, key))
}

fn slash_command_parts(text: &str) -> Option<(String, &str)> {
    let trimmed = text.trim_start();
    let rest = trimmed.strip_prefix('/')?;
    let (cmd, args) = rest
        .split_once(char::is_whitespace)
        .map(|(cmd, args)| (cmd, args.trim()))
        .unwrap_or((rest, ""));
    let cmd = cmd.split('@').next().unwrap_or(cmd).trim();
    (!cmd.is_empty()).then(|| (cmd.to_ascii_lowercase().replace('-', "_"), args))
}

fn content_value_to_text(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    if let Some(parts) = value.as_array() {
        let text = parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        return (!text.trim().is_empty()).then_some(text);
    }
    None
}

fn latest_user_prompt_text(history: &[Value]) -> Option<String> {
    history.iter().rev().find_map(|message| {
        (message.get("role").and_then(Value::as_str) == Some("user"))
            .then(|| message.get("content").and_then(content_value_to_text))
            .flatten()
    })
}

fn flatten_history_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|part| {
                if let Some(text) = part.as_str() {
                    return Some(text.trim());
                }
                let text = part
                    .get("text")
                    .or_else(|| {
                        (part.get("type").and_then(Value::as_str) == Some("text"))
                            .then(|| part.get("content"))
                            .flatten()
                    })
                    .and_then(Value::as_str)?;
                Some(text.trim())
            })
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn history_message_text(message: &Value) -> String {
    flatten_history_text(message.get("content"))
}

fn history_reasoning_text(message: &Value) -> String {
    ["reasoning_content", "reasoning"]
        .iter()
        .map(|key| flatten_history_text(message.get(*key)))
        .find(|text| !text.is_empty())
        .unwrap_or_default()
}

fn history_tool_call_arguments(tool_call: &Value) -> Option<Value> {
    let raw = tool_call
        .get("function")
        .and_then(|function| function.get("arguments"))
        .or_else(|| tool_call.get("arguments"))?;
    match raw {
        Value::String(text) => serde_json::from_str(text)
            .ok()
            .or_else(|| Some(json!(text))),
        Value::Null => None,
        other => Some(other.clone()),
    }
}

fn history_tool_call_name(tool_call: &Value) -> String {
    tool_call
        .get("function")
        .and_then(|function| function.get("name"))
        .or_else(|| tool_call.get("name"))
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("tool")
        .to_string()
}

fn session_info_refresh_timestamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string()
}

fn merge_usage(left: Option<Usage>, right: Option<Usage>) -> Option<Usage> {
    match (left, right) {
        (None, None) => None,
        (Some(usage), None) | (None, Some(usage)) => Some(usage),
        (Some(mut left), Some(right)) => {
            left.input_tokens += right.input_tokens;
            left.output_tokens += right.output_tokens;
            left.total_tokens += right.total_tokens;
            left.thought_tokens = match (left.thought_tokens, right.thought_tokens) {
                (Some(a), Some(b)) => Some(a + b),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            left.cached_read_tokens = match (left.cached_read_tokens, right.cached_read_tokens) {
                (Some(a), Some(b)) => Some(a + b),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            Some(left)
        }
    }
}

fn prompt_response_value(stop_reason: StopReason, usage: Option<Usage>) -> Value {
    serde_json::to_value(PromptResponse { stop_reason, usage }).unwrap_or_else(|_| json!({}))
}

fn session_id_response(session_id: &str) -> Value {
    json!({"sessionId": session_id})
}

fn format_token_count_plain(value: u64) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (idx, ch) in raw.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn append_bounded_title_word(
    out: &mut String,
    char_count: &mut usize,
    byte_len_at_77: &mut usize,
    word: &str,
) -> bool {
    let needs_space = *char_count > 0;
    let mut push_ch = |ch: char| -> bool {
        if *char_count == 80 {
            out.truncate(*byte_len_at_77);
            out.push_str("...");
            return false;
        }
        out.push(ch);
        *char_count += 1;
        if *char_count == 77 {
            *byte_len_at_77 = out.len();
        }
        true
    };
    if needs_space && !push_ch(' ') {
        return false;
    }
    word.chars().all(push_ch)
}

fn bounded_title_from_words<'a>(words: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut out = String::new();
    let mut char_count = 0usize;
    let mut byte_len_at_77 = 0usize;
    for word in words {
        if out.is_empty() {
            out.reserve(80);
        }
        if !append_bounded_title_word(&mut out, &mut char_count, &mut byte_len_at_77, word) {
            return Some(out);
        }
    }
    (char_count > 0).then_some(out)
}

fn session_title_from_history(history: &[Value]) -> Option<String> {
    history.iter().find_map(|message| {
        if message.get("role").and_then(Value::as_str)? != "user" {
            return None;
        }
        let content = message.get("content")?;
        if let Some(text) = content.as_str() {
            bounded_title_from_words(text.split_whitespace())
        } else if let Some(parts) = content.as_array() {
            bounded_title_from_words(
                parts
                    .iter()
                    .filter_map(|part| part.get("text").and_then(Value::as_str))
                    .flat_map(str::split_whitespace),
            )
        } else {
            None
        }
    })
}

fn session_display_title(session: &SessionState) -> Option<String> {
    session
        .title
        .as_deref()
        .map(str::trim)
        .filter(|title| !title.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| session_title_from_history(&session.history))
}

fn opt_str_value(value: Option<&str>) -> Value {
    value.map_or(Value::Null, |s| Value::String(s.to_string()))
}

fn history_message_value(role: &str, content: Value) -> Value {
    let mut map = serde_json::Map::with_capacity(2);
    map.insert("role".to_string(), Value::String(role.to_string()));
    map.insert("content".to_string(), content);
    Value::Object(map)
}

fn session_info_value_with_title(session: &SessionState, title: Option<String>) -> Value {
    let mut map = serde_json::Map::with_capacity(14);
    let mut put = |k: &str, v: Value| {
        map.insert(k.to_string(), v);
    };
    put("sessionId", Value::String(session.session_id.clone()));
    put("session_id", Value::String(session.session_id.clone()));
    put("cwd", Value::String(session.cwd.clone()));
    put("model", opt_str_value(session.model.as_deref()));
    put("provider", opt_str_value(session.provider.as_deref()));
    put("apiMode", opt_str_value(session.api_mode.as_deref()));
    put("baseUrl", opt_str_value(session.base_url.as_deref()));
    put("profile", opt_str_value(session.profile.as_deref()));
    put("home", opt_str_value(session.home.as_deref()));
    put("phase", Value::String(session.phase.as_str().to_string()));
    put("historyLen", Value::from(session.history.len()));
    put("createdAt", Value::String(session.created_at.to_string()));
    put("updatedAt", Value::String(session.updated_at.to_string()));
    put("title", title.map_or(Value::Null, Value::String));
    Value::Object(map)
}

fn session_info_value(session: &SessionState) -> Value {
    let title = session_display_title(session);
    session_info_value_with_title(session, title)
}
