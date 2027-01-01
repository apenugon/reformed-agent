// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

enum ReadEvidence {
    Invalid,
    Missing(usize),
    Structured,
    Text(usize, String),
    Matching(usize),
}

struct ReadRecord {
    raw_path: String,
    evidence: ReadEvidence,
}

struct SearchRecord {
    result_idx: usize,
    path: Option<PathBuf>,
    text: String,
}

fn missing_read_evidence(
    obj: &serde_json::Map<String, Value>,
    path: &str,
    root: &Path,
    result: usize,
) -> ReadEvidence {
    // The registry wraps successful reads of files containing an error field.
    let missing_file = obj.len() == 1
        && obj
            .get("error")
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix("Tool execution failed: I/O error: Failed to read file '"))
            .and_then(|s| s.rsplit_once("': "))
            .is_some_and(|(reported, reason)| {
                !reported.is_empty()
                    && reason.ends_with(" (os error 2)")
                    && root.join(reported) == root.join(path)
            });
    if missing_file {
        ReadEvidence::Missing(result)
    } else {
        ReadEvidence::Invalid
    }
}

fn read_evidence(
    body: &str,
    path: &str,
    root: &Path,
    user: &str,
    value: Option<&str>,
    call: usize,
    result: usize,
) -> ReadEvidence {
    let Ok(reply) = serde_json::from_str::<Value>(body) else {
        return ReadEvidence::Invalid;
    };
    let Some(obj) = reply.as_object() else {
        return if reply.is_array() {
            ReadEvidence::Structured
        } else {
            ReadEvidence::Invalid
        };
    };
    if obj.contains_key("error") {
        return missing_read_evidence(obj, path, root, result);
    }
    if (obj.contains_key("status") || obj.contains_key("success"))
        && looks_like_tool_error_output(body)
    {
        return ReadEvidence::Invalid;
    }
    let Some(text) = reply["result"].as_str() else {
        return ReadEvidence::Structured;
    };
    if budget::is_shortened(text) {
        return ReadEvidence::Invalid;
    }
    // A document with a result field is not a text envelope. The registry
    // also wraps files which would otherwise look like an envelope.
    if obj.len() != 1 || text.trim_start().starts_with('{') {
        return ReadEvidence::Structured;
    }
    if value.is_some_and(|answer| read_contains_requested_value(user, answer, text)) {
        ReadEvidence::Matching(call)
    } else {
        ReadEvidence::Text(result, text.to_string())
    }
}

fn is_turn_user_boundary(msg: &Message) -> bool {
    msg.role == MessageRole::User
        && !msg
            .content
            .as_deref()
            .is_some_and(is_synthetic_finalizer_retry_prompt)
}

// Only pair tool results with earlier calls from this turn.
fn current_reads(
    messages: &[Message],
    user: &str,
    value: Option<&str>,
    root: &Path,
) -> HashMap<PathBuf, Vec<ReadRecord>> {
    let mut completed = HashMap::new();
    let mut reads: HashMap<_, Vec<_>> = HashMap::new();
    for (idx, msg) in messages
        .iter()
        .enumerate()
        .rev()
        .take_while(|(_, m)| !is_turn_user_boundary(m))
    {
        if msg.role == MessageRole::Tool && msg.name.as_deref() == Some("read_file") {
            if let (Some(id), Some(body)) = (
                msg.tool_call_id.as_deref().filter(|s| !s.is_empty()),
                msg.content.as_deref(),
            ) {
                completed.insert(id, (idx, body));
            }
            continue;
        }
        if msg.role != MessageRole::Assistant {
            continue;
        }
        for call in msg.tool_calls.iter().flatten() {
            if call.function.name != "read_file" {
                continue;
            }
            let Some((result, body)) = completed.remove(call.id.as_str()) else {
                continue;
            };
            let Ok(args) = serde_json::from_str::<Value>(&call.function.arguments) else {
                continue;
            };
            let Some(path) = args["path"].as_str().filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            reads.entry(root.join(path)).or_default().push(ReadRecord {
                raw_path: path.to_string(),
                evidence: read_evidence(body, path, root, user, value, idx, result),
            });
        }
    }
    reads
}

fn search_result_text(body: &str) -> Option<String> {
    let reply = serde_json::from_str::<Value>(body).ok()?;
    let obj = reply.as_object()?;
    if obj.contains_key("error")
        || obj.get("truncated").and_then(Value::as_bool) == Some(true)
        || ((obj.contains_key("status") || obj.contains_key("success"))
            && looks_like_tool_error_output(body))
    {
        return None;
    }
    if let Some(matches) = obj.get("matches").and_then(Value::as_array) {
        let mut lines = Vec::new();
        for hit in matches {
            if let Some(file) = hit.get("file").and_then(Value::as_str) {
                lines.push(file);
            }
            if let Some(content) = hit.get("content").and_then(Value::as_str) {
                lines.push(content);
            }
        }
        return Some(lines.join("\n"));
    }
    obj.get("result")
        .and_then(Value::as_str)
        .filter(|text| !budget::is_shortened(text))
        .map(str::to_string)
}

fn current_searches(messages: &[Message], root: &Path) -> Vec<SearchRecord> {
    let mut completed = HashMap::new();
    let mut searches = Vec::new();
    for (idx, msg) in messages
        .iter()
        .enumerate()
        .rev()
        .take_while(|(_, m)| !is_turn_user_boundary(m))
    {
        if msg.role == MessageRole::Tool && msg.name.as_deref() == Some("search_files") {
            if let (Some(id), Some(body)) = (
                msg.tool_call_id.as_deref().filter(|s| !s.is_empty()),
                msg.content.as_deref(),
            ) {
                completed.insert(id, (idx, body));
            }
            continue;
        }
        if msg.role != MessageRole::Assistant {
            continue;
        }
        for call in msg.tool_calls.iter().flatten() {
            if call.function.name != "search_files" {
                continue;
            }
            let Some((result_idx, body)) = completed.remove(call.id.as_str()) else {
                continue;
            };
            let Ok(args) = serde_json::from_str::<Value>(&call.function.arguments) else {
                continue;
            };
            let Some(text) = search_result_text(body) else {
                continue;
            };
            let path = args["path"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(|p| root.join(p));
            searches.push(SearchRecord {
                result_idx,
                path,
                text,
            });
        }
    }
    searches
}

// No condition means both files are required. An unfamiliar condition must
// not let a matching value in the wrong branch satisfy a request.
fn conditional_read_supported(
    user: &str,
    first: &str,
    next: &str,
    primary: &[ReadRecord],
    backup: &[ReadRecord],
) -> Option<bool> {
    let (_, tail) = user.split_once(first)?;
    let (gap, _) = tail.split_once(next)?;
    if !gap
        .split_whitespace()
        .any(|word| word.eq_ignore_ascii_case("if"))
    {
        return None;
    }
    static MISSING: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i)^['"`]?(?:\s+first)?[.,;:]?\s+(?:only\s+)?if\s+(?:it\s+is\s+)?(?:missing|not\s+found|absent)[,:]?\s+(?:then\s+)?(?:please\s+)?(?:(?:use\s+)?read_file(?:\s+(?:on|from))?|read|consult)\s+['"`]?$"#,
        )
        .expect("valid missing-file condition")
    });
    if primary.is_empty() || first == next || !MISSING.is_match(gap) {
        return Some(false);
    }
    if backup.is_empty() {
        return Some(
            primary
                .iter()
                .all(|r| matches!(r.evidence, ReadEvidence::Matching(_))),
        );
    }
    let mut last_missing = 0;
    for read in primary {
        let ReadEvidence::Missing(end) = read.evidence else {
            return Some(false);
        };
        last_missing = last_missing.max(end);
    }
    Some(
        backup
            .iter()
            .all(|r| matches!(r.evidence, ReadEvidence::Matching(start) if start > last_missing)),
    )
}

fn searches_precede_call(
    searches: &[SearchRecord],
    search_scopes: &[PathBuf],
    call_idx: usize,
) -> bool {
    if search_scopes.is_empty() {
        return searches.iter().any(|s| s.result_idx < call_idx);
    }
    search_scopes.iter().all(|scope| {
        searches
            .iter()
            .any(|s| s.path.as_ref() == Some(scope) && s.result_idx < call_idx)
    })
}

fn linked_read_supported(
    reads: &HashMap<PathBuf, Vec<ReadRecord>>,
    read_targets: &[String],
    searches: &[SearchRecord],
    search_scopes: &[PathBuf],
    root: &Path,
) -> bool {
    let mut sources: Vec<(usize, &str)> = Vec::new();
    for scope in search_scopes {
        let scoped: Vec<_> = searches
            .iter()
            .filter(|s| s.path.as_ref() == Some(scope))
            .collect();
        if scoped.is_empty() {
            return false;
        }
        sources.extend(scoped.into_iter().map(|s| (s.result_idx, s.text.as_str())));
    }
    if search_scopes.is_empty() {
        sources.extend(searches.iter().map(|s| (s.result_idx, s.text.as_str())));
    }
    for token in read_targets {
        if let Some(records) = reads.get(&root.join(token)) {
            for record in records {
                if let ReadEvidence::Text(result_idx, text) = &record.evidence {
                    sources.push((*result_idx, text.as_str()));
                }
            }
        }
    }
    reads.values().flatten().any(|record| {
        let ReadEvidence::Matching(call_idx) = record.evidence else {
            return false;
        };
        sources.iter().any(|(result_idx, text)| {
            *result_idx < call_idx && names_read_file(text, &record.raw_path)
        })
    })
}
