// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

enum ReadEvidence {
    Invalid,
    Missing(usize),
    Structured(usize, String),
    Text(usize, usize, String),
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

fn is_tool_error_json(obj: &serde_json::Map<String, Value>) -> bool {
    if obj.get("success") == Some(&Value::Bool(false)) {
        return true;
    }
    obj.get("status").and_then(Value::as_str).is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "error" | "failed" | "failure" | "denied" | "blocked"
        )
    })
}

fn missing_read_evidence(
    obj: &serde_json::Map<String, Value>,
    path: &str,
    root: &Path,
    result: usize,
) -> ReadEvidence {
    let missing_file = obj.len() == 1
        && obj
            .get("error")
            .and_then(Value::as_str)
            .and_then(|s| {
                s.strip_prefix("Tool execution failed: I/O error: Failed to read file '")
                    .or_else(|| s.strip_prefix("Tool execution failed: Failed to read file '"))
            })
            .and_then(|s| s.rsplit_once("': "))
            .is_some_and(|(reported, reason)| {
                !reported.is_empty()
                    && (reason.ends_with(" (os error 2)") || reason.ends_with(" (os error 3)"))
                    && root.join(reported) == root.join(path)
            });
    if missing_file {
        ReadEvidence::Missing(result)
    } else {
        ReadEvidence::Invalid
    }
}

fn is_json_container_text(text: &str) -> bool {
    text.trim_start().starts_with(['{', '['])
        && serde_json::from_str::<Value>(text).is_ok_and(|v| v.is_object() || v.is_array())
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
            ReadEvidence::Structured(result, body.to_string())
        } else {
            ReadEvidence::Invalid
        };
    };
    if obj.get("error").is_some_and(|v| !v.is_null()) {
        return missing_read_evidence(obj, path, root, result);
    }
    if is_tool_error_json(obj) {
        return ReadEvidence::Invalid;
    }
    let Some(text) = (obj.len() == 1)
        .then(|| obj.get("result").and_then(Value::as_str))
        .flatten()
    else {
        return ReadEvidence::Structured(result, body.to_string());
    };
    if budget::is_shortened(text) {
        return ReadEvidence::Invalid;
    }
    if is_json_container_text(text) {
        return ReadEvidence::Structured(result, text.to_string());
    }
    if value.is_some_and(|answer| read_contains_requested_value(user, answer, text)) {
        ReadEvidence::Matching(call)
    } else {
        ReadEvidence::Text(call, result, text.to_string())
    }
}

fn is_turn_user_boundary(msg: &Message) -> bool {
    msg.role == MessageRole::User
        && !msg
            .content
            .as_deref()
            .is_some_and(is_synthetic_finalizer_retry_prompt)
}

// Pair current-turn tool calls with later tool results matching tool name and call id.
fn paired_turn_tool_calls<'a>(
    messages: &'a [Message],
    tool_name: &str,
) -> Vec<(usize, usize, Value, &'a str)> {
    let mut completed = HashMap::new();
    let mut paired = Vec::new();
    for (idx, msg) in messages
        .iter()
        .enumerate()
        .rev()
        .take_while(|(_, m)| !is_turn_user_boundary(m))
    {
        if msg.role == MessageRole::Tool && msg.name.as_deref() == Some(tool_name) {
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
            if call.function.name != tool_name {
                continue;
            }
            let Some((result_idx, body)) = completed.remove(call.id.as_str()) else {
                continue;
            };
            if let Ok(args) = serde_json::from_str::<Value>(&call.function.arguments) {
                paired.push((idx, result_idx, args, body));
            }
        }
    }
    paired
}

fn current_reads(
    messages: &[Message],
    user: &str,
    value: Option<&str>,
    root: &Path,
) -> HashMap<PathBuf, Vec<ReadRecord>> {
    let mut reads: HashMap<_, Vec<_>> = HashMap::new();
    for (call_idx, result_idx, args, body) in paired_turn_tool_calls(messages, "read_file") {
        let Some(path) = args["path"].as_str().filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        reads.entry(root.join(path)).or_default().push(ReadRecord {
            raw_path: path.to_string(),
            evidence: read_evidence(body, path, root, user, value, call_idx, result_idx),
        });
    }
    reads
}

fn has_usable_read(records: &[ReadRecord]) -> bool {
    records
        .iter()
        .any(|r| !matches!(r.evidence, ReadEvidence::Invalid))
}

fn collect_search_entries(obj: &serde_json::Map<String, Value>) -> Option<String> {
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
    let files = obj.get("files").and_then(Value::as_array)?;
    let mut lines = Vec::new();
    for entry in files {
        if let Some(path) = entry
            .as_str()
            .or_else(|| entry.get("path").and_then(Value::as_str))
        {
            lines.push(path);
        }
    }
    Some(lines.join("\n"))
}

fn search_result_text(body: &str) -> Option<String> {
    let reply = serde_json::from_str::<Value>(body).ok()?;
    let obj = reply.as_object()?;
    if obj.get("error").is_some_and(|v| !v.is_null())
        || obj.get("truncated").and_then(Value::as_bool) == Some(true)
        || is_tool_error_json(obj)
    {
        return None;
    }
    if let Some(entries) = collect_search_entries(obj) {
        return Some(entries);
    }
    obj.get("result")
        .and_then(Value::as_str)
        .filter(|text| !budget::is_shortened(text))
        .map(str::to_string)
}

fn current_searches(messages: &[Message], root: &Path) -> Vec<SearchRecord> {
    let has_search_result = messages
        .iter()
        .rev()
        .take_while(|m| !is_turn_user_boundary(m))
        .any(|m| m.role == MessageRole::Tool && m.name.as_deref() == Some("search_files"));
    if !has_search_result {
        return Vec::new();
    }
    let mut searches = Vec::new();
    for (_, result_idx, args, body) in paired_turn_tool_calls(messages, "search_files") {
        if args["pattern"].as_str().is_none_or(|s| s.trim().is_empty()) {
            continue;
        }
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
    searches
}

fn branch_reads_satisfy(
    records: &[ReadRecord],
    token: &str,
    cite_file: bool,
    answer: &str,
    after_idx: Option<usize>,
) -> bool {
    let all_ordered_text = records.iter().all(|r| {
        matches!(
            r.evidence,
            ReadEvidence::Matching(start) | ReadEvidence::Text(start, _, _)
                if after_idx.is_none_or(|m| start > m)
        )
    });
    if !all_ordered_text {
        return false;
    }
    records
        .iter()
        .any(|r| matches!(r.evidence, ReadEvidence::Matching(_)))
        || (cite_file && names_read_file(answer, token))
}

// No condition means both files are required. An unfamiliar condition must
// not let a matching value in the wrong branch satisfy a request.
fn conditional_read_supported(
    user: &str,
    first: &str,
    next: &str,
    primary: &[ReadRecord],
    backup: &[ReadRecord],
    cite_file: bool,
    answer: &str,
) -> Option<bool> {
    let (_, tail) = user.split_once(first)?;
    let (gap, _) = tail.split_once(next)?;
    if !gap.split_whitespace().any(|word| {
        word.trim_matches(|c: char| c.is_ascii_punctuation())
            .eq_ignore_ascii_case("if")
    }) {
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
        return Some(branch_reads_satisfy(
            primary, first, cite_file, answer, None,
        ));
    }
    let mut last_missing = 0;
    for read in primary {
        let ReadEvidence::Missing(end) = read.evidence else {
            return Some(false);
        };
        last_missing = last_missing.max(end);
    }
    Some(branch_reads_satisfy(
        backup,
        next,
        cite_file,
        answer,
        Some(last_missing),
    ))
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

fn requests_linked_read(user: &str, read_targets: &[String], needs_search: bool) -> bool {
    if needs_search && read_targets.is_empty() {
        return true;
    }
    static INDIRECT: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)\b(?:it\s+(?:points\s+to|names|lists|references)|points\s+to|named\s+in|listed\s+in|referenced\s+in)\b",
        )
        .expect("valid indirect read pattern")
    });
    INDIRECT.is_match(user)
}

fn mentions_delimited_path(text: &str, needle: &str) -> bool {
    text.match_indices(needle).any(|(at, _)| {
        let before = text[..at].trim_end_matches(['`', '\'', '"', '(', '[', '*']);
        let after = text[at + needle.len()..].trim_start_matches(['`', '\'', '"', '*', ')']);
        let before_ok = before
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || matches!(c, '=' | ',' | ':' | ';'));
        let after_ok =
            after.chars().next().is_none_or(|c| {
                c.is_whitespace() || matches!(c, ',' | ';' | '|' | '}' | ']' | ')')
            }) || after
                .trim_start_matches(['.', '?', '!', ':'])
                .chars()
                .next()
                .is_none_or(char::is_whitespace);
        before_ok && after_ok
    })
}

fn normalize_source_text(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains('\\') {
        std::borrow::Cow::Owned(text.replace("\\\\", "/").replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

fn source_mentions_path(
    norm_text: &str,
    source_dir: Option<&Path>,
    raw_path: &str,
    root: &Path,
) -> bool {
    let norm_raw = raw_path.replace('\\', "/");
    let stripped = norm_raw.strip_prefix("./").unwrap_or(&norm_raw);
    let joined = root.join(raw_path);
    let mut owned = vec![
        format!("./{stripped}"),
        joined.to_string_lossy().replace('\\', "/"),
    ];
    for base in [Some(root), source_dir].into_iter().flatten() {
        if let Ok(rel) = joined.strip_prefix(base) {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if !rel_s.is_empty() {
                owned.push(format!("./{rel_s}"));
                owned.push(rel_s);
            }
        }
    }
    std::iter::once(norm_raw.as_str())
        .chain(std::iter::once(stripped))
        .chain(owned.iter().map(String::as_str))
        .filter(|c| !c.is_empty())
        .any(|c| mentions_delimited_path(norm_text, c))
}

fn linked_read_sources<'a>(
    reads: &'a HashMap<PathBuf, Vec<ReadRecord>>,
    read_targets: &[String],
    searches: &'a [SearchRecord],
    search_scopes: &[PathBuf],
    needs_search: bool,
    root: &Path,
) -> Vec<(usize, Option<PathBuf>, std::borrow::Cow<'a, str>)> {
    let mut sources = Vec::new();
    if needs_search {
        for scope in search_scopes {
            sources.extend(
                searches
                    .iter()
                    .filter(|s| s.path.as_ref() == Some(scope))
                    .map(|s| (s.result_idx, s.path.clone(), normalize_source_text(&s.text))),
            );
        }
        if search_scopes.is_empty() {
            sources.extend(
                searches
                    .iter()
                    .map(|s| (s.result_idx, s.path.clone(), normalize_source_text(&s.text))),
            );
        }
    }
    for token in read_targets {
        let joined = root.join(token);
        let dir = joined.parent().map(Path::to_path_buf);
        for record in reads.get(&joined).into_iter().flatten() {
            if let ReadEvidence::Text(_, result_idx, text)
            | ReadEvidence::Structured(result_idx, text) = &record.evidence
            {
                sources.push((*result_idx, dir.clone(), normalize_source_text(text)));
            }
        }
    }
    sources
}

fn linked_read_supported(
    reads: &HashMap<PathBuf, Vec<ReadRecord>>,
    read_targets: &[String],
    searches: &[SearchRecord],
    search_scopes: &[PathBuf],
    needs_search: bool,
    root: &Path,
) -> bool {
    let sources = linked_read_sources(
        reads,
        read_targets,
        searches,
        search_scopes,
        needs_search,
        root,
    );
    reads.values().flatten().any(|record| {
        let ReadEvidence::Matching(call_idx) = record.evidence else {
            return false;
        };
        (!needs_search || searches_precede_call(searches, search_scopes, call_idx))
            && sources.iter().any(|(result_idx, dir, norm_text)| {
                *result_idx < call_idx
                    && source_mentions_path(norm_text, dir.as_deref(), &record.raw_path, root)
            })
    })
}
