// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

fn background_job_counts() -> (usize, usize, usize, usize) {
    let jobs_dir = hermes_config::hermes_home().join("background_jobs");
    let mut queued = 0usize;
    let mut running = 0usize;
    let mut completed = 0usize;
    let mut failed = 0usize;
    let Ok(entries) = std::fs::read_dir(jobs_dir) else {
        return (queued, running, completed, failed);
    };
    for entry in entries.filter_map(Result::ok) {
        if entry.path().extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let status = read_json_map(&entry.path())
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        match status.as_str() {
            "queued" => queued = queued.saturating_add(1),
            "running" => running = running.saturating_add(1),
            "completed" => completed = completed.saturating_add(1),
            "failed" => failed = failed.saturating_add(1),
            _ => {}
        }
    }
    (queued, running, completed, failed)
}

#[derive(Debug, Clone)]
struct BackgroundJobRecord {
    id: String,
    status: String,
    task: String,
    pid: Option<u32>,
    attempts: u64,
    created_at: String,
    started_at: String,
    finished_at: String,
    log_path: PathBuf,
    status_path: PathBuf,
}

fn collect_background_jobs(limit: usize) -> Vec<BackgroundJobRecord> {
    let jobs_dir = hermes_config::hermes_home().join("background_jobs");
    let Ok(entries) = std::fs::read_dir(jobs_dir) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let status_path = entry.path();
        if status_path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let map = read_json_map(&status_path);
        if map.is_empty() {
            continue;
        }
        let id = map
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                status_path
                    .file_stem()
                    .and_then(|v| v.to_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| "unknown".to_string());
        let status = map
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let task = map
            .get("task")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let pid = map
            .get("pid")
            .and_then(|v| v.as_u64())
            .and_then(|raw| u32::try_from(raw).ok());
        let attempts = map.get("attempts").and_then(|v| v.as_u64()).unwrap_or(0);
        let created_at = map
            .get("created_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let started_at = map
            .get("started_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let finished_at = map
            .get("finished_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let log_path = map
            .get("log_path")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .unwrap_or_else(|| status_path.with_extension("log"));
        rows.push(BackgroundJobRecord {
            id,
            status,
            task,
            pid,
            attempts,
            created_at,
            started_at,
            finished_at,
            log_path,
            status_path,
        });
    }
    rows.sort_by(|a, b| b.id.cmp(&a.id));
    rows.truncate(limit.max(1));
    rows
}

fn resolve_background_job(id_or_prefix: &str) -> Option<BackgroundJobRecord> {
    let needle = id_or_prefix.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    collect_background_jobs(500).into_iter().find(|job| {
        let id = job.id.to_ascii_lowercase();
        id == needle || id.starts_with(&needle)
    })
}

fn tail_text_lines(text: &str, limit: usize) -> String {
    let rows: Vec<&str> = text.lines().collect();
    let cap = limit.max(1);
    let start = rows.len().saturating_sub(cap);
    rows[start..].join("\n")
}

fn tail_file_lines(path: &Path, limit: usize) -> Result<String, AgentError> {
    let body = std::fs::read_to_string(path).map_err(|e| {
        AgentError::Io(format!(
            "Failed to read background log {}: {}",
            path.display(),
            e
        ))
    })?;
    Ok(tail_text_lines(&body, limit))
}

fn render_background_status(limit: usize) -> String {
    let (queued, running, completed, failed) = background_job_counts();
    let rows = collect_background_jobs(limit);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Background queue status: queued={} running={} completed={} failed={}",
        queued, running, completed, failed
    );
    if rows.is_empty() {
        out.push_str("\nNo background jobs found.");
        return out;
    }
    out.push_str("\nRecent background jobs:\n");
    for (idx, row) in rows.iter().enumerate() {
        let pid_suffix = row.pid.map(|pid| format!(" pid={pid}")).unwrap_or_default();
        let _ = writeln!(
            out,
            "{}. {} [{}{}] attempts={} task={}",
            idx + 1,
            row.id,
            row.status,
            pid_suffix,
            row.attempts,
            truncate_chars(row.task.trim(), 84)
        );
    }
    out.push_str("\nUse `/background tail <job-id> [N]` to inspect logs.");
    out
}

async fn handle_mission_command(app: &mut App, args: &[&str]) -> Result<CommandResult, AgentError> {
    let action = args
        .first()
        .copied()
        .unwrap_or("status")
        .to_ascii_lowercase();
    match action.as_str() {
        "init" => {
            let force = args.contains(&"--force");
            let mut written = ensure_alpha_runtime_bootstrap(force)?;
            written.extend(ensure_trading_runtime_bootstrap(force)?);
            let mut details = String::new();
            for path in written {
                let _ = writeln!(details, "- {}", path.display());
            }
            if !force {
                details.push_str(
                    "Files that already existed were kept. To empty the event queue and reset the mission files, trading settings, objective and quorum settings and lessons to their defaults, use `/mission init --force`.\n",
                );
            }
            emit_command_output(
                app,
                format!(
                    "Mission runtime initialized.\n{details}Use `/mission status` to inspect active loops."
                ),
            );
            Ok(CommandResult::Handled)
        }
        "recover" => {
            let recovered = recover_orphan_loop_events(600)?;
            emit_command_output(
                app,
                format!(
                    "Mission queue recovery complete. Marked {} orphaned running event(s).",
                    recovered
                ),
            );
            Ok(CommandResult::Handled)
        }
        "replay" => {
            let limit = args
                .get(1)
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(32);
            let replayed = replay_loop_queue(limit)?;
            emit_command_output(
                app,
                format!(
                    "Mission queue replay complete. Replayed {} event(s) (limit={}).",
                    replayed, limit
                ),
            );
            Ok(CommandResult::Handled)
        }
        "enqueue" => {
            if args.len() < 4 {
                emit_command_output(
                    app,
                    "Usage: /mission enqueue <loop-id> <event-type> <payload text>",
                );
                return Ok(CommandResult::Handled);
            }
            let loop_id = args[1];
            let event_type = args[2];
            let payload = args[3..].join(" ");
            let event = enqueue_loop_event(loop_id, event_type, &payload)?;
            emit_command_output(
                app,
                format!(
                    "Queued mission event {} loop={} type={} status={}",
                    event.id, event.loop_id, event.event_type, event.status
                ),
            );
            Ok(CommandResult::Handled)
        }
        "trading" => {
            let sub = args
                .get(1)
                .copied()
                .unwrap_or("status")
                .to_ascii_lowercase();
            match sub.as_str() {
                "status" | "show" => {
                    let report = load_last_trading_alpha_report()?;
                    emit_command_output(app, render_trading_alpha_board(&report));
                    Ok(CommandResult::Handled)
                }
                "refresh" | "run" | "scan" => {
                    let report = refresh_trading_alpha_report()?;
                    emit_command_output(app, render_trading_alpha_board(&report));
                    Ok(CommandResult::Handled)
                }
                "postmortem" => {
                    let report = load_last_trading_alpha_report()?;
                    emit_command_output(
                        app,
                        format!("Trading postmortem\n\n{}", report.postmortem),
                    );
                    Ok(CommandResult::Handled)
                }
                "autoresearch" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Autoresearch artifacts\n");
                    out.push_str("----------------------\n");
                    out.push_str(&format!("hypotheses: {}\n", report.hypotheses.len()));
                    for h in report.hypotheses.iter().take(12) {
                        let _ = writeln!(
                            out,
                            "- {} novelty={:.3} expected_gain_sol={:.4} :: {}",
                            h.id, h.novelty_score, h.expected_gain_sol, h.statement
                        );
                    }
                    out.push_str("\nexperiments:\n");
                    for e in report.experiments.iter().take(12) {
                        let _ = writeln!(
                            out,
                            "- {} {} -> {} pass={}",
                            e.id, e.control, e.treatment, e.pass_criterion
                        );
                    }
                    out.push_str("\nbacktest_matrix:\n");
                    for row in report.backtest_matrix.iter().take(20) {
                        let _ = writeln!(out, "- {}", row);
                    }
                    out.push_str("\nwalkforward_checks:\n");
                    for row in report.walkforward_checks.iter().take(20) {
                        let _ = writeln!(out, "- {}", row);
                    }
                    out.push_str("\nmeta_ranking:\n");
                    for row in report.meta_ranking.iter().take(20) {
                        let _ = writeln!(out, "- {}", row);
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                "allocator" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Capital Allocator\n");
                    out.push_str("-----------------\n");
                    for row in &report.capital_allocator {
                        let _ = writeln!(
                            out,
                            "- {} weight={:.4} capital_sol={:.6} max_loss_sol={:.6} throttle={:.3}",
                            row.project_id,
                            row.target_weight,
                            row.target_capital_sol,
                            row.max_loss_budget_sol,
                            row.throttle_factor
                        );
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                "governor" => {
                    let report = load_last_trading_alpha_report()?;
                    emit_command_output(
                        app,
                        format!(
                            "Portfolio Risk Governor\n\nmode={}\nhalt_new_entries={}\nmax_portfolio_drawdown_pct={:.4}\nmax_project_drawdown_pct={:.4}\nmax_ruin_probability={:.4}\nreason={}",
                            report.risk_governor.mode,
                            report.risk_governor.halt_new_entries,
                            report.risk_governor.max_portfolio_drawdown_pct,
                            report.risk_governor.max_project_drawdown_pct,
                            report.risk_governor.max_ruin_probability,
                            report.risk_governor.reason
                        ),
                    );
                    Ok(CommandResult::Handled)
                }
                "drift" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Repo Drift Sentinel\n");
                    out.push_str("-------------------\n");
                    for row in &report.repo_drift {
                        let _ = writeln!(
                            out,
                            "- {} state={} head={} baseline={} dirty_files={} changed_since_baseline={}",
                            row.project_id,
                            row.drift_state,
                            row.git_head,
                            row.baseline_head,
                            row.dirty_files,
                            row.changed_since_baseline
                        );
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                "audit" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Run Context Audits\n");
                    out.push_str("------------------\n");
                    for row in &report.run_context_audits {
                        let _ = writeln!(
                            out,
                            "- {} passed={} files_scanned={} missing={}",
                            row.project_id,
                            row.passed,
                            row.files_scanned,
                            csv_or_none(&row.missing_metrics)
                        );
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                "provenance" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Env Provenance Gates\n");
                    out.push_str("--------------------\n");
                    for row in &report.env_provenance {
                        let _ = writeln!(
                            out,
                            "- {} passed={} inspected_files={} conflicts={} decision={}",
                            row.project_id,
                            row.passed,
                            row.inspected_files.len(),
                            csv_or_none(&row.conflicting_keys),
                            row.decision
                        );
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                "replay" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Replay Canary Harness\n");
                    out.push_str("---------------------\n");
                    for row in &report.replay_canary {
                        let _ = writeln!(
                            out,
                            "- {} sample_size={} pass_rate={:.3} decision={}",
                            row.project_id, row.sample_size, row.pass_rate, row.decision
                        );
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                "runbook" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Automated Remediation Runbook (Dry Run)\n");
                    out.push_str("---------------------------------------\n");
                    for row in &report.remediation_runbook {
                        let _ = writeln!(
                            out,
                            "- [{}] {} :: {}\n  cmd: {}\n  why: {}",
                            row.priority, row.project_id, row.title, row.command, row.rationale
                        );
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                "sources" => {
                    let report = load_last_trading_alpha_report()?;
                    let mut out = String::new();
                    out.push_str("Research Source Ingestion\n");
                    out.push_str("-------------------------\n");
                    for row in &report.research_sources {
                        let _ = writeln!(
                            out,
                            "- {}:{} found={} items={} path={}",
                            row.project_id, row.source, row.found, row.items, row.path
                        );
                    }
                    emit_command_output(app, out.trim_end());
                    Ok(CommandResult::Handled)
                }
                _ => {
                    emit_command_output(
                        app,
                        "Usage: /mission trading [status|refresh|postmortem|autoresearch|allocator|governor|drift|audit|provenance|replay|runbook|sources]",
                    );
                    Ok(CommandResult::Handled)
                }
            }
        }
        "status" | "show" => {
            let loops = load_alpha_loops()?;
            let (queued, running, completed, failed) = background_job_counts();
            let board = render_mission_board(
                &app.current_model,
                app.session_objective.as_deref(),
                (queued, running, completed, failed),
            )
            .await?;
            let enabled = loops.iter().filter(|l| l.enabled).count();
            let trading = loops.iter().filter(|l| l.trading_sensitive).count();
            let public = loops.len().saturating_sub(trading);
            let mut out = String::new();
            out.push_str(&board);
            let _ = writeln!(
                out,
                "\nLoop inventory: total={} enabled={} trading_private={} public={}",
                loops.len(),
                enabled,
                trading,
                public
            );
            out.push_str("\nActions:\n");
            out.push_str("- /mission init [--force]\n");
            out.push_str("- /mission recover\n");
            out.push_str("- /mission replay [limit]\n");
            out.push_str("- /mission enqueue <loop-id> <event-type> <payload>\n");
            out.push_str("- /mission trading [status|refresh|postmortem|autoresearch|allocator|governor|drift|audit|provenance|replay|runbook|sources]\n");
            out.push_str("- /objective <text>\n");
            out.push_str("- /background <task>\n");
            emit_command_output(app, out.trim_end());
            Ok(CommandResult::Handled)
        }
        _ => {
            emit_command_output(
                app,
                "Usage: /mission [status|init [--force]|recover|replay [limit]|enqueue <loop-id> <event-type> <payload>|trading ...]",
            );
            Ok(CommandResult::Handled)
        }
    }
}

fn csv_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_string()
    } else {
        items.join(",")
    }
}

fn handle_save_command(app: &mut App, args: &[&str]) -> Result<CommandResult, AgentError> {
    save_session_as(app, "/save", args, "Session saved to")
}

/// Saves the chat under the name in `args`, or its session ID. A name already
/// taken is refused unless `--force` is given.
fn save_session_as(
    app: &mut App,
    command: &str,
    args: &[&str],
    saved: &str,
) -> Result<CommandResult, AgentError> {
    let force = args.contains(&"--force");
    let name = args.iter().copied().find(|arg| *arg != "--force");
    let taken = name.filter(|name| !force && saved_chat_exists(app, name));
    let reply = match taken {
        Some(name) => format!(
            "A saved chat named '{name}' already exists, so nothing was saved. Use another name, or replace it with `{command} {name} --force`."
        ),
        None => format!("{saved} {}", app.persist_session_snapshot(name)?.display()),
    };
    emit_command_output(app, reply);
    Ok(CommandResult::Handled)
}

fn saved_chat_exists(app: &App, name: &str) -> bool {
    let file = format!("{name}.json");
    app.state_root.join("sessions").join(file).exists()
}

fn enumerate_saved_sessions(sessions_dir: &Path) -> Vec<(String, PathBuf, SystemTime)> {
    let mut entries: Vec<(String, PathBuf, SystemTime)> = std::fs::read_dir(sessions_dir)
        .ok()
        .into_iter()
        .flat_map(|rd| rd.filter_map(|e| e.ok()))
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                return None;
            }
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if stem.trim().is_empty() {
                return None;
            }
            let modified = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            Some((stem, path, modified))
        })
        .collect();
    entries.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    entries
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotIntegrity {
    valid: bool,
    reason: Option<String>,
    session_id: Option<String>,
    message_count: usize,
}

impl SnapshotIntegrity {
    fn invalid(reason: String) -> Self {
        Self {
            valid: false,
            reason: Some(reason),
            session_id: None,
            message_count: 0,
        }
    }
}

const SNAPSHOT_STREAM_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024;
const SNAPSHOT_STREAM_BUFFER_BYTES: usize = 64 * 1024;
const SNAPSHOT_PARALLEL_MIN_FILES: usize = 16;
const SNAPSHOT_PARALLEL_MIN_BYTES: u64 = 512 * 1024;
const SNAPSHOT_MAX_WORKERS: usize = 8;
const SNAPSHOT_INDEX_MAGIC: &[u8; 8] = b"RSIDX\x01\x00\x00";
const SNAPSHOT_INDEX_HEADER_BYTES: usize = 8 + 32;
const SNAPSHOT_INDEX_MAX_BYTES: u64 = 32 * 1024 * 1024;
const SNAPSHOT_INDEX_MAX_ENTRIES: usize = 500_000;
const SNAPSHOT_FLAG_VALID: u8 = 1 << 0;
const SNAPSHOT_FLAG_HAS_SESSION_ID: u8 = 1 << 1;
const SNAPSHOT_FLAG_HAS_REASON: u8 = 1 << 2;

#[derive(Default)]
struct ParsedSnapshot {
    session_id: Option<String>,
    message_count: Option<usize>,
}

fn drain_json_seq<'de, A: serde::de::SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_json_map<'de, A: serde::de::MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map
        .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
        .is_some()
    {}
    Ok(())
}

trait JsonLenientMode: Sized {
    type Output: Default;

    fn visit_str(value: &str) -> Self::Output {
        let _ = value;
        Self::Output::default()
    }

    fn visit_seq<'de, A: serde::de::SeqAccess<'de>>(seq: A) -> Result<Self::Output, A::Error> {
        drain_json_seq(seq)?;
        Ok(Self::Output::default())
    }

    fn visit_map<'de, A: serde::de::MapAccess<'de>>(map: A) -> Result<Self::Output, A::Error> {
        drain_json_map(map)?;
        Ok(Self::Output::default())
    }
}

struct JsonLenient<M: JsonLenientMode>(M::Output);

struct JsonLenientVisitor<M>(std::marker::PhantomData<M>);

impl<'de, M: JsonLenientMode> serde::de::Visitor<'de> for JsonLenientVisitor<M> {
    type Value = JsonLenient<M>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(JsonLenient(M::Output::default()))
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(JsonLenient(M::Output::default()))
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(JsonLenient(M::Output::default()))
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(JsonLenient(M::Output::default()))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(JsonLenient(M::visit_str(value)))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(JsonLenient(M::Output::default()))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        Ok(JsonLenient(M::visit_seq(seq)?))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        Ok(JsonLenient(M::visit_map(map)?))
    }
}

impl<'de, M: JsonLenientMode> Deserialize<'de> for JsonLenient<M> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonLenientVisitor(std::marker::PhantomData))
    }
}

struct JsonKeyMapper<F>(F);

impl<'de, T, F: FnOnce(&str) -> T> serde::de::DeserializeSeed<'de> for JsonKeyMapper<F> {
    type Value = T;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<T, D::Error> {
        struct KeyVisitor<F>(F);

        impl<T, F: FnOnce(&str) -> T> serde::de::Visitor<'_> for KeyVisitor<F> {
            type Value = T;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("JSON object key")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<T, E> {
                Ok((self.0)(value))
            }
        }

        deserializer.deserialize_str(KeyVisitor(self.0))
    }
}

enum SnapshotRootField {
    SessionInfo,
    Messages,
    Other,
}

struct SnapshotRootMode;

impl JsonLenientMode for SnapshotRootMode {
    type Output = ParsedSnapshot;

    fn visit_map<'de, A: serde::de::MapAccess<'de>>(mut map: A) -> Result<Self::Output, A::Error> {
        let mut parsed = ParsedSnapshot::default();
        while let Some(field) = map.next_key_seed(JsonKeyMapper(|key: &str| match key {
            "session_info" => SnapshotRootField::SessionInfo,
            "messages" => SnapshotRootField::Messages,
            _ => SnapshotRootField::Other,
        }))? {
            match field {
                SnapshotRootField::SessionInfo => {
                    parsed.session_id = map.next_value::<JsonLenient<SessionInfoMode>>()?.0;
                }
                SnapshotRootField::Messages => {
                    parsed.message_count = map.next_value::<JsonLenient<MessageCountMode>>()?.0;
                }
                SnapshotRootField::Other => {
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(parsed)
    }
}

struct MessageCountMode;

impl JsonLenientMode for MessageCountMode {
    type Output = Option<usize>;

    fn visit_seq<'de, A: serde::de::SeqAccess<'de>>(mut seq: A) -> Result<Self::Output, A::Error> {
        let mut count = 0usize;
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
            count += 1;
        }
        Ok(Some(count))
    }
}

struct SessionInfoMode;

impl JsonLenientMode for SessionInfoMode {
    type Output = Option<String>;

    fn visit_map<'de, A: serde::de::MapAccess<'de>>(mut map: A) -> Result<Self::Output, A::Error> {
        let mut session_id = None;
        while let Some(is_session_id) =
            map.next_key_seed(JsonKeyMapper(|k: &str| k == "session_id"))?
        {
            if is_session_id {
                session_id = map.next_value::<JsonLenient<StringValueMode>>()?.0;
            } else {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(session_id)
    }
}

struct StringValueMode;

impl JsonLenientMode for StringValueMode {
    type Output = Option<String>;

    fn visit_str(value: &str) -> Self::Output {
        Some(value.to_owned())
    }
}

/// Validates UTF-8 across arbitrary streaming read boundaries so `IgnoredAny`
/// rejects invalid UTF-8 identically to `std::fs::read_to_string`.
struct Utf8ValidatingReader<R> {
    inner: R,
    pending: [u8; 4],
    pending_len: usize,
}

impl<R> Utf8ValidatingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            pending: [0; 4],
            pending_len: 0,
        }
    }

    fn invalid_utf8() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    }

    fn complete_pending(&mut self, chunk: &[u8]) -> std::io::Result<Option<usize>> {
        let mut head = [0u8; 4];
        head[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
        let take = (4 - self.pending_len).min(chunk.len());
        head[self.pending_len..self.pending_len + take].copy_from_slice(&chunk[..take]);
        let total = self.pending_len + take;
        match std::str::from_utf8(&head[..total]) {
            Ok(text) => {
                let first_len = text.chars().next().map_or(0, char::len_utf8);
                let consumed = first_len - self.pending_len;
                self.pending_len = 0;
                Ok(Some(consumed))
            }
            Err(err) if err.valid_up_to() > 0 => {
                let consumed = err.valid_up_to() - self.pending_len;
                self.pending_len = 0;
                Ok(Some(consumed))
            }
            Err(err) if err.error_len().is_none() => {
                self.pending[..total].copy_from_slice(&head[..total]);
                self.pending_len = total;
                Ok(None)
            }
            Err(_) => Err(Self::invalid_utf8()),
        }
    }
}

impl<R: std::io::Read> std::io::Read for Utf8ValidatingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let read = self.inner.read(buf)?;
        if read == 0 {
            if self.pending_len > 0 {
                return Err(Self::invalid_utf8());
            }
            return Ok(0);
        }
        let offset = if self.pending_len > 0 {
            let Some(consumed) = self.complete_pending(&buf[..read])? else {
                return Ok(read);
            };
            consumed
        } else {
            0
        };
        match std::str::from_utf8(&buf[offset..read]) {
            Ok(_) => Ok(read),
            Err(err) if err.error_len().is_none() => {
                let tail = &buf[offset + err.valid_up_to()..read];
                self.pending[..tail.len()].copy_from_slice(tail);
                self.pending_len = tail.len();
                Ok(read)
            }
            Err(_) => Err(Self::invalid_utf8()),
        }
    }
}

fn finalize_parsed_snapshot(
    result: Result<JsonLenient<SnapshotRootMode>, serde_json::Error>,
) -> SnapshotIntegrity {
    let parsed = match result {
        Ok(JsonLenient(parsed)) => parsed,
        Err(err) if err.is_io() => {
            return SnapshotIntegrity::invalid(format!("read_failed: {err}"));
        }
        Err(err) => {
            return SnapshotIntegrity::invalid(format!("json_invalid: {err}"));
        }
    };
    let Some(message_count) = parsed.message_count else {
        return SnapshotIntegrity {
            valid: false,
            reason: Some("missing_messages_array".to_string()),
            session_id: parsed.session_id,
            message_count: 0,
        };
    };
    SnapshotIntegrity {
        valid: true,
        reason: None,
        session_id: parsed.session_id,
        message_count,
    }
}

fn parse_snapshot_str(text: &str) -> SnapshotIntegrity {
    finalize_parsed_snapshot(serde_json::from_str(text))
}

fn parse_snapshot_reader(reader: impl std::io::Read) -> SnapshotIntegrity {
    let validating = Utf8ValidatingReader::new(reader);
    let buffered = std::io::BufReader::with_capacity(SNAPSHOT_STREAM_BUFFER_BYTES, validating);
    finalize_parsed_snapshot(serde_json::from_reader(buffered))
}

fn inspect_snapshot_reader_with_threshold<R: std::io::Read>(
    reader: R,
    size_hint: u64,
    scratch: &mut Vec<u8>,
    stream_threshold: u64,
) -> SnapshotIntegrity {
    if size_hint > stream_threshold {
        return parse_snapshot_reader(reader);
    }
    scratch.clear();
    let reserve_len = usize::try_from(size_hint)
        .unwrap_or(0)
        .saturating_add(1)
        .min(usize::try_from(stream_threshold).unwrap_or(usize::MAX));
    scratch.reserve(reserve_len);
    let mut limited = std::io::Read::take(reader, stream_threshold.saturating_add(1));
    if let Err(err) = std::io::Read::read_to_end(&mut limited, scratch) {
        return SnapshotIntegrity::invalid(format!("read_failed: {err}"));
    }
    if (scratch.len() as u64) > stream_threshold {
        let chained = std::io::Read::chain(
            std::io::Cursor::new(scratch.as_slice()),
            limited.into_inner(),
        );
        return parse_snapshot_reader(chained);
    }
    match std::str::from_utf8(scratch) {
        Ok(text) => parse_snapshot_str(text),
        Err(err) => SnapshotIntegrity::invalid(format!("read_failed: {err}")),
    }
}

fn inspect_snapshot_file_with_threshold(
    file: &std::fs::File,
    scratch: &mut Vec<u8>,
    stream_threshold: u64,
) -> SnapshotIntegrity {
    let size_hint = file
        .metadata()
        .map(|meta| meta.len())
        .unwrap_or(stream_threshold.saturating_add(1));
    inspect_snapshot_reader_with_threshold(file, size_hint, scratch, stream_threshold)
}

fn inspect_snapshot_integrity(path: &Path) -> SnapshotIntegrity {
    let (file, _) = match hermes_config::open_regular_file_no_follow(path, path) {
        Ok(opened) => opened,
        Err(err) => return SnapshotIntegrity::invalid(format!("read_failed: {err}")),
    };
    let mut scratch = Vec::new();
    inspect_snapshot_file_with_threshold(&file, &mut scratch, SNAPSHOT_STREAM_THRESHOLD_BYTES)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedSnapshotEntry {
    file_len: u64,
    modified_unix_nanos: i128,
    valid: bool,
    message_count: usize,
    session_id: Option<String>,
    reason: Option<String>,
}

impl CachedSnapshotEntry {
    fn to_integrity(&self) -> SnapshotIntegrity {
        SnapshotIntegrity {
            valid: self.valid,
            reason: self.reason.clone(),
            session_id: self.session_id.clone(),
            message_count: self.message_count,
        }
    }
}

#[derive(Debug, Clone)]
struct ScannedSessionSnapshot {
    stem: String,
    size: u64,
    modified: SystemTime,
    integrity: SnapshotIntegrity,
}

fn system_time_to_unix_nanos(time: SystemTime) -> Option<i128> {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).ok(),
        Err(err) => i128::try_from(err.duration().as_nanos())
            .ok()
            .and_then(i128::checked_neg),
    }
}

fn snapshot_index_cache_path(home: &Path) -> PathBuf {
    home.join("cache").join("sessions-index.v1")
}

fn push_index_str(out: &mut Vec<u8>, value: &str) {
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&value.as_bytes()[..len as usize]);
}

fn encode_snapshot_index(entries: &HashMap<String, CachedSnapshotEntry>) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + entries.len().saturating_mul(64));
    let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    payload.extend_from_slice(&count.to_le_bytes());
    for (filename, entry) in entries.iter().take(count as usize) {
        push_index_str(&mut payload, filename);
        payload.extend_from_slice(&entry.file_len.to_le_bytes());
        payload.extend_from_slice(&entry.modified_unix_nanos.to_le_bytes());
        let mut flags = 0u8;
        if entry.valid {
            flags |= SNAPSHOT_FLAG_VALID;
        }
        if entry.session_id.is_some() {
            flags |= SNAPSHOT_FLAG_HAS_SESSION_ID;
        }
        if entry.reason.is_some() {
            flags |= SNAPSHOT_FLAG_HAS_REASON;
        }
        payload.push(flags);
        payload.extend_from_slice(&(entry.message_count as u64).to_le_bytes());
        if let Some(session_id) = &entry.session_id {
            push_index_str(&mut payload, session_id);
        }
        if let Some(reason) = &entry.reason {
            push_index_str(&mut payload, reason);
        }
    }
    let digest = Sha256::digest(&payload);
    let mut out = Vec::with_capacity(SNAPSHOT_INDEX_HEADER_BYTES + payload.len());
    out.extend_from_slice(SNAPSHOT_INDEX_MAGIC);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&payload);
    out
}

struct SnapshotIndexReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SnapshotIndexReader<'a> {
    fn read_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.pos.checked_add(N)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Some(out)
    }

    fn read_u8(&mut self) -> Option<u8> {
        Some(self.read_array::<1>()?[0])
    }

    fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_i128(&mut self) -> Option<i128> {
        Some(i128::from_le_bytes(self.read_array::<16>()?))
    }

    fn read_str(&mut self) -> Option<String> {
        let len = usize::try_from(self.read_u32()?).ok()?;
        let end = self.pos.checked_add(len)?;
        let raw = self.bytes.get(self.pos..end)?;
        self.pos = end;
        std::str::from_utf8(raw).ok().map(ToOwned::to_owned)
    }
}

fn decode_entry_flags(flags: u8, message_count: usize) -> Option<(bool, bool, bool)> {
    let allowed = SNAPSHOT_FLAG_VALID | SNAPSHOT_FLAG_HAS_SESSION_ID | SNAPSHOT_FLAG_HAS_REASON;
    if flags & !allowed != 0 {
        return None;
    }
    let valid = (flags & SNAPSHOT_FLAG_VALID) != 0;
    let has_session_id = (flags & SNAPSHOT_FLAG_HAS_SESSION_ID) != 0;
    let has_reason = (flags & SNAPSHOT_FLAG_HAS_REASON) != 0;
    if (valid && has_reason) || (!valid && message_count != 0) {
        return None;
    }
    Some((valid, has_session_id, has_reason))
}

fn decode_snapshot_index_entry(
    reader: &mut SnapshotIndexReader<'_>,
) -> Option<(String, CachedSnapshotEntry)> {
    let filename = reader.read_str()?;
    let file_len = reader.read_u64()?;
    let modified_unix_nanos = reader.read_i128()?;
    let flags = reader.read_u8()?;
    let message_count = usize::try_from(reader.read_u64()?).ok()?;
    let (valid, has_session_id, has_reason) = decode_entry_flags(flags, message_count)?;
    let session_id = if has_session_id {
        Some(reader.read_str()?)
    } else {
        None
    };
    let reason = if has_reason {
        Some(reader.read_str()?)
    } else {
        None
    };
    Some((
        filename,
        CachedSnapshotEntry {
            file_len,
            modified_unix_nanos,
            valid,
            message_count,
            session_id,
            reason,
        },
    ))
}

fn decode_snapshot_index(bytes: &[u8]) -> Option<HashMap<String, CachedSnapshotEntry>> {
    if bytes.len() < SNAPSHOT_INDEX_HEADER_BYTES + 4 || &bytes[..8] != SNAPSHOT_INDEX_MAGIC {
        return None;
    }
    let payload = &bytes[SNAPSHOT_INDEX_HEADER_BYTES..];
    if Sha256::digest(payload).as_slice() != &bytes[8..SNAPSHOT_INDEX_HEADER_BYTES] {
        return None;
    }
    let mut reader = SnapshotIndexReader {
        bytes: payload,
        pos: 0,
    };
    let count = usize::try_from(reader.read_u32()?).ok()?;
    if count > SNAPSHOT_INDEX_MAX_ENTRIES {
        return None;
    }
    let mut entries = HashMap::with_capacity(count.min(4096));
    for _ in 0..count {
        let (filename, entry) = decode_snapshot_index_entry(&mut reader)?;
        entries.insert(filename, entry);
    }
    (reader.pos == payload.len()).then_some(entries)
}

fn load_snapshot_index_with_limit(
    cache_path: &Path,
    max_bytes: u64,
) -> (HashMap<String, CachedSnapshotEntry>, bool) {
    let (Some(cache_dir), Some(file_name)) = (cache_path.parent(), cache_path.file_name()) else {
        return (HashMap::new(), false);
    };
    let Ok(Some(pinned)) = hermes_config::pinned_dir::PinnedDir::open_tree(cache_dir) else {
        return (HashMap::new(), false);
    };
    let Ok(file) = pinned.open_regular_file(file_name) else {
        return (HashMap::new(), false);
    };
    let mut bytes = Vec::new();
    let mut limited = std::io::Read::take(file, max_bytes.saturating_add(1));
    if std::io::Read::read_to_end(&mut limited, &mut bytes).is_err()
        || (bytes.len() as u64) > max_bytes
    {
        return (HashMap::new(), false);
    }
    match decode_snapshot_index(&bytes) {
        Some(entries) => (entries, true),
        None => (HashMap::new(), false),
    }
}

fn load_snapshot_index(cache_path: &Path) -> (HashMap<String, CachedSnapshotEntry>, bool) {
    load_snapshot_index_with_limit(cache_path, SNAPSHOT_INDEX_MAX_BYTES)
}

fn save_snapshot_index(cache_path: &Path, entries: &HashMap<String, CachedSnapshotEntry>) {
    let Some(cache_dir) = cache_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    match std::fs::symlink_metadata(cache_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => return,
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if hermes_config::create_dir_owner_only(cache_dir).is_err() {
                return;
            }
        }
        Err(_) => return,
    }
    let bytes = encode_snapshot_index(entries);
    let _ = hermes_config::atomic_write_bytes_no_follow(cache_path, &bytes, None);
}

fn metadata_stat_key(meta: Option<&std::fs::Metadata>) -> Option<(u64, i128)> {
    let meta = meta?;
    let mtime = system_time_to_unix_nanos(meta.modified().ok()?)?;
    Some((meta.len(), mtime))
}

fn is_cacheable_integrity(integrity: &SnapshotIntegrity) -> bool {
    integrity.valid
        || !integrity
            .reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("read_failed"))
}

fn build_cache_entry(
    entry: &hermes_config::pinned_dir::PinnedEntryStat,
    meta_before: Option<&std::fs::Metadata>,
    meta_after: Option<&std::fs::Metadata>,
    integrity: &SnapshotIntegrity,
) -> Option<CachedSnapshotEntry> {
    if !is_cacheable_integrity(integrity) {
        return None;
    }
    let expected = (entry.len, system_time_to_unix_nanos(entry.modified?)?);
    if metadata_stat_key(meta_before) != Some(expected)
        || metadata_stat_key(meta_after) != Some(expected)
    {
        return None;
    }
    Some(CachedSnapshotEntry {
        file_len: expected.0,
        modified_unix_nanos: expected.1,
        valid: integrity.valid,
        message_count: integrity.message_count,
        session_id: integrity.session_id.clone(),
        reason: integrity.reason.clone(),
    })
}

fn inspect_pinned_snapshot(
    pinned: &hermes_config::pinned_dir::PinnedDir,
    entry: &hermes_config::pinned_dir::PinnedEntryStat,
    scratch: &mut Vec<u8>,
) -> (SnapshotIntegrity, Option<CachedSnapshotEntry>) {
    let file = match pinned.open_regular_file(&entry.name) {
        Ok(file) => file,
        Err(err) => {
            return (
                SnapshotIntegrity::invalid(format!("read_failed: {err}")),
                None,
            );
        }
    };
    let meta_before = file.metadata().ok();
    let integrity =
        inspect_snapshot_file_with_threshold(&file, scratch, SNAPSHOT_STREAM_THRESHOLD_BYTES);
    let meta_after = file.metadata().ok();
    let cached = build_cache_entry(entry, meta_before.as_ref(), meta_after.as_ref(), &integrity);
    (integrity, cached)
}

fn inspect_misses_parallel(
    pinned: &hermes_config::pinned_dir::PinnedDir,
    misses: &[(usize, &hermes_config::pinned_dir::PinnedEntryStat)],
    worker_count: usize,
) -> Vec<(usize, SnapshotIntegrity, Option<CachedSnapshotEntry>)> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let run_worker = || {
        let mut scratch = Vec::new();
        let mut local = Vec::new();
        loop {
            let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(&(slot, entry)) = misses.get(idx) else {
                break;
            };
            let (integrity, cached) = inspect_pinned_snapshot(pinned, entry, &mut scratch);
            local.push((slot, integrity, cached));
        }
        local
    };
    std::thread::scope(|scope| {
        let handles: Vec<_> = (1..worker_count).map(|_| scope.spawn(run_worker)).collect();
        let mut results = run_worker();
        for handle in handles {
            results.extend(handle.join().expect("snapshot scanner worker panicked"));
        }
        results
    })
}

fn snapshot_stem(name: &std::ffi::OsStr) -> String {
    Path::new(name)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn snapshot_worker_count(miss_count: usize, miss_bytes: u64) -> usize {
    if miss_count < SNAPSHOT_PARALLEL_MIN_FILES && miss_bytes < SNAPSHOT_PARALLEL_MIN_BYTES {
        return 1;
    }
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, SNAPSHOT_MAX_WORKERS)
        .min(miss_count)
}

fn lookup_cached_snapshot(
    entry: &hermes_config::pinned_dir::PinnedEntryStat,
    cached_index: &HashMap<String, CachedSnapshotEntry>,
) -> Option<(String, CachedSnapshotEntry)> {
    let filename = entry.name.to_str()?;
    let mtime = system_time_to_unix_nanos(entry.modified?)?;
    let cached = cached_index.get(filename)?;
    (cached.file_len == entry.len && cached.modified_unix_nanos == mtime)
        .then(|| (filename.to_owned(), cached.clone()))
}

fn partition_snapshot_entries<'a>(
    json_entries: &'a [hermes_config::pinned_dir::PinnedEntryStat],
    cached_index: &HashMap<String, CachedSnapshotEntry>,
    results: &mut [Option<ScannedSessionSnapshot>],
    next_cache: &mut HashMap<String, CachedSnapshotEntry>,
) -> (
    Vec<(usize, &'a hermes_config::pinned_dir::PinnedEntryStat)>,
    u64,
) {
    use hermes_config::pinned_dir::PinnedEntryKind;

    let mut misses = Vec::new();
    let mut miss_bytes = 0u64;
    for (slot, entry) in json_entries.iter().enumerate() {
        let modified = entry.modified.unwrap_or(SystemTime::UNIX_EPOCH);
        if entry.is_link || entry.kind != PinnedEntryKind::RegularFile {
            results[slot] = Some(ScannedSessionSnapshot {
                stem: snapshot_stem(&entry.name),
                size: entry.len,
                modified,
                integrity: SnapshotIntegrity::invalid(
                    "read_failed: refusing non-regular or linked snapshot".to_string(),
                ),
            });
            continue;
        }
        if let Some((filename, cached)) = lookup_cached_snapshot(entry, cached_index) {
            results[slot] = Some(ScannedSessionSnapshot {
                stem: snapshot_stem(&entry.name),
                size: entry.len,
                modified,
                integrity: cached.to_integrity(),
            });
            next_cache.insert(filename, cached);
        } else {
            miss_bytes = miss_bytes.saturating_add(entry.len);
            misses.push((slot, entry));
        }
    }
    (misses, miss_bytes)
}

fn fill_snapshot_misses(
    pinned: &hermes_config::pinned_dir::PinnedDir,
    json_entries: &[hermes_config::pinned_dir::PinnedEntryStat],
    misses: &[(usize, &hermes_config::pinned_dir::PinnedEntryStat)],
    miss_bytes: u64,
    results: &mut [Option<ScannedSessionSnapshot>],
    next_cache: &mut HashMap<String, CachedSnapshotEntry>,
) -> bool {
    if misses.is_empty() {
        return false;
    }
    let workers = snapshot_worker_count(misses.len(), miss_bytes);
    let mut any_cached = false;
    for (slot, integrity, cached) in inspect_misses_parallel(pinned, misses, workers) {
        let entry = &json_entries[slot];
        if let (Some(filename), Some(cached)) = (entry.name.to_str(), cached) {
            next_cache.insert(filename.to_owned(), cached);
            any_cached = true;
        }
        results[slot] = Some(ScannedSessionSnapshot {
            stem: snapshot_stem(&entry.name),
            size: entry.len,
            modified: entry.modified.unwrap_or(SystemTime::UNIX_EPOCH),
            integrity,
        });
    }
    any_cached
}

fn scan_session_snapshots(
    sessions_dir: &Path,
    cache_path: Option<&Path>,
) -> Vec<ScannedSessionSnapshot> {
    let Ok(Some(pinned)) = hermes_config::pinned_dir::PinnedDir::open_tree(sessions_dir) else {
        return Vec::new();
    };
    let json_entries: Vec<_> = pinned
        .list_entries_with_stats()
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| Path::new(&entry.name).extension() == Some(std::ffi::OsStr::new("json")))
        .collect();
    if json_entries.is_empty() {
        return Vec::new();
    }

    let (cached_index, cache_valid) = cache_path
        .map(load_snapshot_index)
        .unwrap_or_else(|| (HashMap::new(), false));
    let mut results: Vec<Option<ScannedSessionSnapshot>> = vec![None; json_entries.len()];
    let mut next_cache = HashMap::with_capacity(json_entries.len());
    let (misses, miss_bytes) =
        partition_snapshot_entries(&json_entries, &cached_index, &mut results, &mut next_cache);
    let any_cached = fill_snapshot_misses(
        &pinned,
        &json_entries,
        &misses,
        miss_bytes,
        &mut results,
        &mut next_cache,
    );
    if let Some(cache_path) = cache_path {
        let cache_dirty = !cache_valid || any_cached || next_cache.len() != cached_index.len();
        if cache_dirty {
            save_snapshot_index(cache_path, &next_cache);
        }
    }
    results.into_iter().flatten().collect()
}

async fn scan_session_snapshots_async(
    sessions_dir: PathBuf,
    cache_path: Option<PathBuf>,
) -> Vec<ScannedSessionSnapshot> {
    tokio::task::spawn_blocking(move || {
        scan_session_snapshots(&sessions_dir, cache_path.as_deref())
    })
    .await
    .expect("snapshot scanner task panicked")
}

fn is_canonical_snapshot_name(name: &str, integrity: &SnapshotIntegrity) -> bool {
    let stem = name.trim();
    let Some(session_id) = integrity
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    !stem.is_empty() && stem.eq_ignore_ascii_case(session_id)
}

fn resolve_saved_session_entry<'a>(
    entries: &'a [(String, PathBuf, SystemTime)],
    requested: &str,
) -> Result<&'a (String, PathBuf, SystemTime), String> {
    if let Some(entry) = entries
        .iter()
        .find(|(name, _, _)| name.eq_ignore_ascii_case(requested))
    {
        return Ok(entry);
    }

    let prefix_matches: Vec<&(String, PathBuf, SystemTime)> = entries
        .iter()
        .filter(|(name, _, _)| name.starts_with(requested))
        .collect();
    match prefix_matches.as_slice() {
        [entry] => Ok(*entry),
        [] => Err(format!("not_found: {}", requested)),
        many => Err(format!(
            "ambiguous: {}",
            many.iter()
                .map(|entry| format!("`{}`", entry.0))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn load_messages_from_snapshot(path: &Path) -> Result<Vec<hermes_core::Message>, AgentError> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| AgentError::Io(format!("Failed to read session: {}", e)))?;
    let data: serde_json::Value = serde_json::from_str(&content)
        .map_err(|e| AgentError::Config(format!("Failed to parse session: {}", e)))?;
    let messages = data
        .get("messages")
        .and_then(|m| m.as_array())
        .ok_or_else(|| AgentError::Config("Session file has no messages array.".to_string()))?;
    Ok(crate::app::messages_from_rows(messages))
}

fn message_signature(message: &hermes_core::Message) -> String {
    let role = match message.role {
        hermes_core::MessageRole::System => "system",
        hermes_core::MessageRole::User => "user",
        hermes_core::MessageRole::Assistant => "assistant",
        hermes_core::MessageRole::Tool => "tool",
    };
    // Most calls have no words, and results repeat, so their IDs count too.
    let calls = message.tool_calls.iter().flatten().map(|call| &call.id);
    [role, message.content.as_deref().unwrap_or_default()]
        .into_iter()
        .chain(message.tool_call_id.iter().chain(calls).map(String::as_str))
        .collect::<Vec<_>>()
        .join("|")
}

fn summarize_branch_diff(
    left_name: &str,
    left_messages: &[hermes_core::Message],
    right_name: &str,
    right_messages: &[hermes_core::Message],
) -> String {
    let left_set: HashSet<String> = left_messages.iter().map(message_signature).collect();
    let right_set: HashSet<String> = right_messages.iter().map(message_signature).collect();
    let only_left = left_set.difference(&right_set).count();
    let only_right = right_set.difference(&left_set).count();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Branch diff: `{}` vs `{}`",
        left_name.trim(),
        right_name.trim()
    );
    let _ = writeln!(
        out,
        "  messages: {} vs {}",
        left_messages.len(),
        right_messages.len()
    );
    let _ = writeln!(out, "  unique_to_{}: {}", left_name.trim(), only_left);
    let _ = writeln!(out, "  unique_to_{}: {}", right_name.trim(), only_right);
    let left_last = left_messages
        .iter()
        .rev()
        .find(|m| m.role == hermes_core::MessageRole::Assistant)
        .and_then(|m| m.content.as_deref())
        .unwrap_or("");
    let right_last = right_messages
        .iter()
        .rev()
        .find(|m| m.role == hermes_core::MessageRole::Assistant)
        .and_then(|m| m.content.as_deref())
        .unwrap_or("");
    let _ = writeln!(
        out,
        "  last_assistant_{}: {}",
        left_name.trim(),
        truncate_chars(left_last, 120)
    );
    let _ = writeln!(
        out,
        "  last_assistant_{}: {}",
        right_name.trim(),
        truncate_chars(right_last, 120)
    );
    out.trim_end().to_string()
}

/// Replaces the conversation with `messages` from `<name>.json`, which holds
/// the chat `held` and used `model`.
///
/// Saves go to the session ID. Only a file named after the ID it holds is that
/// chat's own copy, so any other gets a new ID: under the one it holds it would
/// replace the chat it was copied from. A chat not saved yet under its ID is
/// saved at once, so that drafts, titles and edits find it. It takes the time
/// of `<name>.json`, so that the latest chat stays the one last written to.
pub fn continue_saved_chat(
    app: &mut App,
    name: &str,
    held: Option<&str>,
    messages: Vec<hermes_core::Message>,
    model: Option<&str>,
    personality: Option<&str>,
) -> Result<(), AgentError> {
    let id = held
        .map(str::trim)
        .filter(|held| held.eq_ignore_ascii_case(name))
        .map_or_else(
            || uuid::Uuid::new_v4().to_string(),
            crate::app::resumed_session_id,
        );
    // Build with the saved personality. A failed load keeps the previous chat intact.
    let previous = app.current_personality.take();
    app.restore_personality(personality);
    if let Err(error) = app.resume_session_id(id) {
        app.current_personality = previous;
        return Err(error);
    }
    app.messages = messages;
    app.ui_messages.clear();
    app.history_redone_from = Some(0);
    if let Some(model) = model.filter(|model| !model.eq_ignore_ascii_case(&app.current_model)) {
        app.switch_model(model);
    }
    if !saved_chat_exists(app, &app.session_id) {
        match app.persist_session_snapshot(None) {
            // Without the time, the copy is only listed as newer than it is.
            Ok(copy) => drop(copy_modified_time(
                &copy.with_file_name(format!("{name}.json")),
                &copy,
            )),
            Err(err) => tracing::warn!("loaded session not saved yet: {err}"),
        }
    }
    Ok(())
}

fn copy_modified_time(from: &Path, to: &Path) -> std::io::Result<()> {
    let time = std::fs::metadata(from)?.modified()?;
    std::fs::File::options()
        .write(true)
        .open(to)?
        .set_modified(time)
}

fn load_session_from_path(
    app: &mut App,
    session_name: &str,
    path: &Path,
    resume_mode: bool,
) -> Result<CommandResult, AgentError> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| AgentError::Io(format!("Failed to read session: {}", e)))?;
    let data: serde_json::Value = serde_json::from_str(&content)
        .map_err(|e| AgentError::Config(format!("Failed to parse session: {}", e)))?;

    let Some(messages) = data.get("messages").and_then(|m| m.as_array()) else {
        emit_command_output(app, "Session file has no messages array.");
        return Ok(CommandResult::Handled);
    };

    let session_info = data.get("session_info");
    let saved = |field: &str| {
        session_info
            .and_then(|s| s.get(field))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let previous = app.current_model.clone();
    continue_saved_chat(
        app,
        session_name,
        saved("session_id").filter(|_| resume_mode),
        crate::app::messages_from_rows(messages),
        saved("model"),
        saved("personality"),
    )?;
    let mut model_note = String::new();
    if app.current_model != previous {
        model_note = format!("\nModel restored: {} -> {}", previous, app.current_model);
    }

    let verb = if resume_mode { "Resumed" } else { "Loaded" };
    emit_command_output(
        app,
        format!(
            "{} session '{}' ({} messages; session_id={}){}",
            verb,
            session_name,
            app.messages.len(),
            app.session_id,
            model_note
        ),
    );
    Ok(CommandResult::Handled)
}

fn handle_load_command(app: &mut App, args: &[&str]) -> Result<CommandResult, AgentError> {
    let home = hermes_config::hermes_home();
    let sessions_dir = home.join("sessions");

    if args.is_empty() {
        if !sessions_dir.exists() {
            emit_command_output(app, "No saved sessions found.");
            return Ok(CommandResult::Handled);
        }
        let mut entries =
            scan_session_snapshots(&sessions_dir, Some(&snapshot_index_cache_path(&home)));
        entries.retain(|entry| !entry.stem.trim().is_empty());
        entries.sort_by(|a, b| {
            b.modified
                .cmp(&a.modified)
                .then_with(|| a.stem.cmp(&b.stem))
        });
        if entries.is_empty() {
            emit_command_output(app, "No saved sessions found.");
        } else {
            let mut out = String::from("Saved sessions:\n");
            for (idx, entry) in entries.into_iter().enumerate() {
                let integrity = entry.integrity;
                let marker = if integrity.valid { "✓" } else { "⚠" };
                let detail = if integrity.valid {
                    format!(
                        "session_id={} messages={}",
                        integrity.session_id.unwrap_or_else(|| "?".to_string()),
                        integrity.message_count
                    )
                } else {
                    integrity
                        .reason
                        .unwrap_or_else(|| "invalid snapshot".to_string())
                };
                if idx == 0 {
                    let _ = writeln!(out, "- {} `{}` (latest) — {}", marker, entry.stem, detail);
                } else {
                    let _ = writeln!(out, "- {} `{}` — {}", marker, entry.stem, detail);
                }
            }
            out.push_str("\nUsage: `/load <session-name>` or `/resume [session-name]`");
            emit_command_output(app, out.trim_end());
        }
        return Ok(CommandResult::Handled);
    }

    let name = args[0];
    let path = sessions_dir.join(format!("{}.json", name));
    if !path.exists() {
        emit_command_output(
            app,
            format!("Session '{}' not found at {}", name, path.display()),
        );
        return Ok(CommandResult::Handled);
    }
    load_session_from_path(app, name, &path, false)
}

fn handle_resume_command(app: &mut App, args: &[&str]) -> Result<CommandResult, AgentError> {
    let sessions_dir = hermes_config::hermes_home().join("sessions");
    if !sessions_dir.exists() {
        emit_command_output(app, "No saved sessions found.");
        return Ok(CommandResult::Handled);
    }
    let entries = enumerate_saved_sessions(&sessions_dir);
    if entries.is_empty() {
        emit_command_output(app, "No saved sessions found.");
        return Ok(CommandResult::Handled);
    }

    if args.is_empty() {
        // Like `hermes resume`, a bare resume skips one-shot runs.
        let candidates: Vec<_> = entries
            .iter()
            .filter(|(_, path, _)| !crate::app::is_oneshot_snapshot_path(path))
            .collect();
        let pick = candidates
            .iter()
            .find(|(name, path, _)| {
                let integrity = inspect_snapshot_integrity(path);
                integrity.valid
                    && integrity.message_count > 0
                    && is_canonical_snapshot_name(name, &integrity)
            })
            .or_else(|| {
                candidates.iter().find(|(name, path, _)| {
                    let integrity = inspect_snapshot_integrity(path);
                    integrity.valid && is_canonical_snapshot_name(name, &integrity)
                })
            })
            .or_else(|| {
                candidates
                    .iter()
                    .find(|(_, path, _)| inspect_snapshot_integrity(path).valid)
            });
        if let Some((name, path, _)) = pick {
            return load_session_from_path(app, name, path, true);
        }
        emit_command_output(
            app,
            "No valid saved sessions found (all snapshots are malformed). Use `/sessions` to inspect and `/save` to create a fresh checkpoint.",
        );
        return Ok(CommandResult::Handled);
    }

    let requested = args[0];
    match resolve_saved_session_entry(&entries, requested) {
        Ok((name, path, _)) => {
            let integrity = inspect_snapshot_integrity(path);
            if !integrity.valid {
                emit_command_output(
                    app,
                    format!(
                        "Session '{}' is present but invalid: {}.\nUse `/sessions` to inspect snapshot health.",
                        requested,
                        integrity
                            .reason
                            .unwrap_or_else(|| "malformed session snapshot".to_string())
                    ),
                );
                return Ok(CommandResult::Handled);
            }
            load_session_from_path(app, name, path, true)
        }
        Err(err) if err.starts_with("not_found:") => {
            emit_command_output(
                app,
                format!(
                    "Session '{}' not found. Use `/load` to list saved sessions.",
                    requested
                ),
            );
            Ok(CommandResult::Handled)
        }
        Err(err) => {
            emit_command_output(
                app,
                format!(
                    "Session name '{}' is ambiguous. Matches: {}",
                    requested,
                    err.trim_start_matches("ambiguous: ")
                ),
            );
            Ok(CommandResult::Handled)
        }
    }
}

fn handle_sessions_command(app: &mut App, args: &[&str]) -> Result<CommandResult, AgentError> {
    if args.is_empty() {
        return handle_load_command(app, args);
    }
    let action = args[0].to_ascii_lowercase();
    if action == "doctor" || action == "verify" {
        let home = hermes_config::hermes_home();
        let sessions_dir = home.join("sessions");
        let mut entries =
            scan_session_snapshots(&sessions_dir, Some(&snapshot_index_cache_path(&home)));
        entries.retain(|entry| !entry.stem.trim().is_empty());
        entries.sort_by(|a, b| {
            b.modified
                .cmp(&a.modified)
                .then_with(|| a.stem.cmp(&b.stem))
        });
        if entries.is_empty() {
            emit_command_output(app, "No saved sessions found.");
            return Ok(CommandResult::Handled);
        }
        let mut invalid = Vec::new();
        let mut by_session_id: HashMap<String, Vec<String>> = HashMap::new();
        for entry in entries {
            let integrity = entry.integrity;
            if integrity.valid {
                if let Some(id) = integrity.session_id {
                    by_session_id.entry(id).or_default().push(entry.stem);
                }
            } else {
                invalid.push((
                    entry.stem,
                    integrity
                        .reason
                        .unwrap_or_else(|| "invalid snapshot".to_string()),
                ));
            }
        }
        let split = by_session_id
            .iter()
            .filter(|(_, names)| names.len() > 1)
            .map(|(session_id, names)| format!("{} => {}", session_id, names.join(", ")))
            .collect::<Vec<_>>();
        let mut out = String::new();
        out.push_str("Session snapshot doctor\n");
        out.push_str("-----------------------\n");
        let _ = writeln!(out, "invalid_snapshots={}", invalid.len());
        let _ = writeln!(out, "split_session_ids={}", split.len());
        if !invalid.is_empty() {
            out.push_str("invalid_details:\n");
            for (name, reason) in invalid.into_iter().take(20) {
                let _ = writeln!(out, "- {}: {}", name, reason);
            }
        }
        if !split.is_empty() {
            out.push_str("split_details:\n");
            for row in split.into_iter().take(20) {
                let _ = writeln!(out, "- {}", row);
            }
        }
        out.push_str("Recommendation: `/save` now to create a fresh canonical checkpoint.");
        emit_command_output(app, out.trim_end());
        return Ok(CommandResult::Handled);
    }
    handle_resume_command(app, args)
}

fn persist_browser_cdp_url(url: Option<&str>) -> Result<(), AgentError> {
    let env_path = hermes_config::hermes_home().join(".env");
    let mut lines: Vec<String> = std::fs::read_to_string(&env_path)
        .unwrap_or_default()
        .lines()
        .map(|line| line.to_string())
        .collect();
    let key = "CHROME_CDP_URL=";
    lines.retain(|line| !line.starts_with(key));
    if let Some(value) = url.map(str::trim).filter(|v| !v.is_empty()) {
        lines.push(format!("CHROME_CDP_URL={}", value));
    }
    let parent = env_path.parent().unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| AgentError::Io(format!("Failed to create {}: {}", parent.display(), e)))?;
    let mut payload = lines.join("\n");
    if !payload.is_empty() {
        payload.push('\n');
    }
    std::fs::write(&env_path, payload)
        .map_err(|e| AgentError::Io(format!("Failed to write {}: {}", env_path.display(), e)))?;
    Ok(())
}

fn browser_http_probe_base(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{}", rest)
    } else if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{}", rest)
    } else {
        trimmed.to_string()
    }
}

const DEFAULT_BROWSER_CDP_PORT: u16 = 9222;
const DEFAULT_BROWSER_CDP_URL: &str = "http://127.0.0.1:9222";
const DARWIN_BROWSER_APPS: &[&str] = &[
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
];
const LINUX_BROWSER_GROUPS: &[(&[&str], &[&str])] = &[
    (
        &["google-chrome", "google-chrome-stable"],
        &[
            "/opt/google/chrome/chrome",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
        ],
    ),
    (
        &["chromium-browser", "chromium"],
        &["/usr/bin/chromium-browser", "/usr/bin/chromium"],
    ),
    (
        &["brave-browser", "brave-browser-stable", "brave"],
        &[
            "/usr/bin/brave-browser",
            "/usr/bin/brave-browser-stable",
            "/usr/bin/brave",
            "/snap/bin/brave",
            "/opt/brave.com/brave/brave-browser",
            "/opt/brave.com/brave/brave",
            "/opt/brave-bin/brave",
        ],
    ),
    (
        &["microsoft-edge", "microsoft-edge-stable", "msedge"],
        &[
            "/usr/bin/microsoft-edge",
            "/usr/bin/microsoft-edge-stable",
            "/opt/microsoft/msedge/microsoft-edge",
            "/opt/microsoft/msedge/msedge",
        ],
    ),
];
const WINDOWS_BROWSER_GROUPS: &[(&[&str], &[&[&str]])] = &[
    (
        &["chrome.exe", "chrome"],
        &[&["Google", "Chrome", "Application", "chrome.exe"]],
    ),
    (
        &["chromium.exe", "chromium"],
        &[
            &["Chromium", "Application", "chrome.exe"],
            &["Chromium", "Application", "chromium.exe"],
        ],
    ),
    (
        &["brave.exe", "brave"],
        &[&["BraveSoftware", "Brave-Browser", "Application", "brave.exe"]],
    ),
    (
        &["msedge.exe", "msedge"],
        &[&["Microsoft", "Edge", "Application", "msedge.exe"]],
    ),
];

fn chrome_debug_data_dir() -> PathBuf {
    hermes_config::hermes_home().join("chrome-debug")
}

fn chrome_debug_args(port: u16) -> Vec<String> {
    vec![
        format!("--remote-debugging-port={port}"),
        format!("--user-data-dir={}", chrome_debug_data_dir().display()),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
    ]
}

fn path_key(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn push_browser_candidate<F>(
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    candidate: Option<String>,
    is_file: &F,
) where
    F: Fn(&str) -> bool,
{
    let Some(candidate) = candidate.filter(|v| !v.trim().is_empty()) else {
        return;
    };
    let key = path_key(&candidate);
    if seen.insert(key) && is_file(&candidate) {
        out.push(candidate);
    }
}

fn join_windows_path(base: &str, parts: &[&str]) -> String {
    let mut result = base.trim_end_matches(['\\', '/']).to_string();
    for part in parts {
        result.push('\\');
        result.push_str(part);
    }
    result
}

fn chrome_debug_candidates_with<E, W, F>(
    system: &str,
    env_get: E,
    which: W,
    is_file: F,
) -> Vec<String>
where
    E: Fn(&str) -> Option<String>,
    W: Fn(&str) -> Option<String>,
    F: Fn(&str) -> bool,
{
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if system == "Darwin" {
        for app in DARWIN_BROWSER_APPS {
            push_browser_candidate(&mut out, &mut seen, Some((*app).to_string()), &is_file);
        }
        return out;
    }

    if system == "Windows" {
        let install_bases = [
            env_get("ProgramFiles"),
            env_get("ProgramFiles(x86)"),
            env_get("LOCALAPPDATA"),
        ];
        for (names, install_groups) in WINDOWS_BROWSER_GROUPS {
            for name in *names {
                push_browser_candidate(&mut out, &mut seen, which(name), &is_file);
            }
            for base in install_bases.iter().flatten() {
                for parts in *install_groups {
                    push_browser_candidate(
                        &mut out,
                        &mut seen,
                        Some(join_windows_path(base, parts)),
                        &is_file,
                    );
                }
            }
        }
        return out;
    }

    for (names, install_paths) in LINUX_BROWSER_GROUPS {
        for name in *names {
            push_browser_candidate(&mut out, &mut seen, which(name), &is_file);
        }
        for install_path in *install_paths {
            push_browser_candidate(
                &mut out,
                &mut seen,
                Some((*install_path).to_string()),
                &is_file,
            );
        }
    }
    for base in ["/mnt/c/Program Files", "/mnt/c/Program Files (x86)"] {
        for (_, install_groups) in WINDOWS_BROWSER_GROUPS {
            for parts in *install_groups {
                push_browser_candidate(
                    &mut out,
                    &mut seen,
                    Some(join_windows_path(base, parts)),
                    &is_file,
                );
            }
        }
    }
    out
}

fn which_on_path(name: &str) -> Option<String> {
    let candidate = Path::new(name);
    if candidate.is_absolute() && candidate.is_file() {
        return Some(name.to_string());
    }
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let joined = dir.join(name);
        if joined.is_file() {
            return Some(joined.display().to_string());
        }
    }
    None
}

fn get_chrome_debug_candidates(system: &str) -> Vec<String> {
    chrome_debug_candidates_with(
        system,
        |key| std::env::var(key).ok(),
        which_on_path,
        |candidate| Path::new(candidate).is_file(),
    )
}

fn quote_posix_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@%_+=:,./-".contains(c))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        arg.to_string()
    } else {
        format!("\"{}\"", arg.replace('"', "\\\""))
    }
}

fn manual_chrome_debug_command_with_candidates(
    port: u16,
    system: &str,
    candidates: &[String],
) -> Option<String> {
    if let Some(first) = candidates.first() {
        let mut argv = vec![first.clone()];
        argv.extend(chrome_debug_args(port));
        let rendered = if system == "Windows" {
            argv.iter()
                .map(|arg| quote_windows_arg(arg))
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            argv.iter()
                .map(|arg| quote_posix_arg(arg))
                .collect::<Vec<_>>()
                .join(" ")
        };
        return Some(rendered);
    }

    if system == "Darwin" {
        return Some(format!(
            "open -a \"Google Chrome\" --args --remote-debugging-port={port} --user-data-dir=\"{}\" --no-first-run --no-default-browser-check",
            chrome_debug_data_dir().display()
        ));
    }
    None
}

fn manual_chrome_debug_command(port: u16, system: &str) -> Option<String> {
    let candidates = get_chrome_debug_candidates(system);
    manual_chrome_debug_command_with_candidates(port, system, &candidates)
}

fn try_launch_chrome_debug(port: u16, system: &str) -> bool {
    let candidates = get_chrome_debug_candidates(system);
    try_launch_chrome_debug_with_candidates(port, &candidates)
}

fn try_launch_chrome_debug_with_candidates(port: u16, candidates: &[String]) -> bool {
    if candidates.is_empty() {
        return false;
    }
    let _ = std::fs::create_dir_all(chrome_debug_data_dir());
    for candidate in candidates {
        let mut command = Command::new(candidate);
        command.args(chrome_debug_args(port));
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(hermes_core::subprocess::windows_no_window_creation_flags(
                0x00000008 | 0x00000200,
            ));
        }
        if command.spawn().is_ok() {
            return true;
        }
    }
    false
}

async fn browser_probe(endpoint: &str) -> Result<String, AgentError> {
    let base = browser_http_probe_base(endpoint)
        .trim_end_matches('/')
        .to_string();
    let url = format!("{}/json/version", base);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .build()
        .map_err(|e| AgentError::Io(format!("Failed to create browser probe client: {}", e)))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| AgentError::Io(format!("Browser probe failed at {}: {}", url, e)))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .unwrap_or_else(|_| String::from("<unavailable>"));
    if !status.is_success() {
        return Err(AgentError::Io(format!(
            "Browser probe failed at {} with status {}",
            url, status
        )));
    }
    let payload: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| AgentError::Config(format!("Browser probe parse failed: {}", e)))?;
    let browser = payload
        .get("Browser")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let ws_url = payload
        .get("webSocketDebuggerUrl")
        .and_then(|v| v.as_str())
        .unwrap_or("<missing>");
    Ok(format!(
        "Connected CDP endpoint: {}\nBrowser: {}\nWebSocket target: {}",
        endpoint.trim(),
        browser,
        ws_url
    ))
}

#[cfg(target_os = "macos")]
fn browser_launch_system() -> &'static str {
    "Darwin"
}

#[cfg(target_os = "windows")]
fn browser_launch_system() -> &'static str {
    "Windows"
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn browser_launch_system() -> &'static str {
    "Linux"
}

fn handle_browser_launch_with(
    app: &mut App,
    args: &[&str],
    system: &str,
    launch: impl FnOnce(u16, &str) -> bool,
    manual_command: impl FnOnce(u16, &str) -> Option<String>,
) -> Result<CommandResult, AgentError> {
    let port = args
        .get(1)
        .and_then(|raw| raw.parse::<u16>().ok())
        .unwrap_or(DEFAULT_BROWSER_CDP_PORT);
    let endpoint = format!("http://127.0.0.1:{port}");
    if launch(port, system) {
        std::env::set_var("CHROME_CDP_URL", &endpoint);
        persist_browser_cdp_url(Some(&endpoint))?;
        emit_command_output(
            app,
            format!(
                "Launched Chromium-family browser debug session on {endpoint}. Saved CHROME_CDP_URL to {}/.env.",
                hermes_config::hermes_home().display()
            ),
        );
    } else {
        let manual = manual_command(port, system).unwrap_or_else(|| {
            "Install Chrome/Chromium/Brave/Edge and rerun `/browser launch`.".to_string()
        });
        emit_command_output(
            app,
            format!("Could not auto-launch a Chromium-family browser.\nManual command:\n{manual}"),
        );
    }
    Ok(CommandResult::Handled)
}

async fn handle_browser_command(app: &mut App, args: &[&str]) -> Result<CommandResult, AgentError> {
    handle_browser_command_with(
        app,
        args,
        browser_launch_system(),
        try_launch_chrome_debug,
        manual_chrome_debug_command,
    )
    .await
}

async fn handle_browser_command_with(
    app: &mut App,
    args: &[&str],
    system: &str,
    launch: impl FnOnce(u16, &str) -> bool,
    manual_command: impl FnOnce(u16, &str) -> Option<String>,
) -> Result<CommandResult, AgentError> {
    let action = args
        .first()
        .copied()
        .unwrap_or("status")
        .to_ascii_lowercase();
    match action.as_str() {
        "status" | "show" => {
            let endpoint = std::env::var("CHROME_CDP_URL")
                .unwrap_or_else(|_| DEFAULT_BROWSER_CDP_URL.to_string());
            match browser_probe(&endpoint).await {
                Ok(summary) => emit_command_output(app, summary),
                Err(err) => emit_command_output(
                    app,
                    format!(
                        "Browser status (configured endpoint: {})\nProbe error: {}\nTip: `/browser connect [ws://host:port or http://host:port]` or `/browser launch`",
                        endpoint, err
                    ),
                ),
            }
            Ok(CommandResult::Handled)
        }
        "connect" => {
            let endpoint = args.get(1).copied().unwrap_or(DEFAULT_BROWSER_CDP_URL);
            std::env::set_var("CHROME_CDP_URL", endpoint);
            persist_browser_cdp_url(Some(endpoint))?;
            match browser_probe(endpoint).await {
                Ok(summary) => emit_command_output(
                    app,
                    format!(
                        "{}\n\nSaved CHROME_CDP_URL to {}/.env",
                        summary,
                        hermes_config::hermes_home().display()
                    ),
                ),
                Err(err) => emit_command_output(
                    app,
                    format!(
                        "Saved CHROME_CDP_URL={}, but probe failed: {}\nStart Chrome with --remote-debugging-port=9222 and retry `/browser status`.",
                        endpoint, err
                    ),
                ),
            }
            Ok(CommandResult::Handled)
        }
        "launch" | "start" => {
            handle_browser_launch_with(app, args, system, launch, manual_command)
        }
        "disconnect" => {
            std::env::remove_var("CHROME_CDP_URL");
            persist_browser_cdp_url(None)?;
            emit_command_output(
                app,
                "Browser CDP override removed. Runtime will fall back to default local endpoint (http://localhost:9222) unless configured elsewhere.",
            );
            Ok(CommandResult::Handled)
        }
        _ => {
            emit_command_output(
                app,
                "Usage: /browser [status|connect [ws://host:port|http://host:port]|launch [port]|disconnect]",
            );
            Ok(CommandResult::Handled)
        }
    }
}

struct QueuedBackgroundJob {
    id: String,
    task: String,
    status_path: PathBuf,
    log_path: PathBuf,
}

include!("command_background_browser/triage_background.rs");

#[cfg(all(test, any(coverage, feature = "coverage-gen")))]
#[path = "command_background_browser_coverage_gen.rs"]
mod coverage_gen_commands_command_background_browser;
