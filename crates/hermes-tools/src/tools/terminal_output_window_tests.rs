// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Parity and coverage tests for tail-window pre-slicing in `process_output_for_model`
//! and single-pass stream cleaning in `TerminalHandler::execute_in`.

use super::tests::{block_on, EnvGuard};
use super::*;
use crate::ansi_strip::strip_ansi_in_value;
use crate::test_env::lock_env;
use hermes_core::AgentError;

/// Exact pre-optimisation reference pipeline: full ANSI strip -> full redact -> tail drain.
fn reference_process_output_for_model(mut report: Value, window: usize) -> String {
    fn redact(value: &mut Value, window: usize) {
        match value {
            Value::String(text) => *text = redact_terminal_output_text(text),
            Value::Array(items) => items.iter_mut().for_each(|item| redact(item, window)),
            Value::Object(fields) => {
                for (key, field) in fields {
                    redact(field, window);
                    if let ("output" | "output_preview", Value::String(text)) =
                        (key.as_str(), field)
                    {
                        let start = text.ceil_char_boundary(text.len().saturating_sub(window));
                        text.drain(..start);
                    }
                }
            }
            _ => {}
        }
    }
    strip_ansi_in_value(&mut report);
    redact(&mut report, window);
    report.to_string()
}

fn synthetic_gh_token() -> String {
    format!("{}_{}", "ghp", "A".repeat(36))
}

fn synthetic_sk_token() -> String {
    format!("{}-{}", "sk", "k9".repeat(15))
}

fn synthetic_pem_block(body_lines: usize) -> String {
    let header = format!("-----{} {}-----", "BEGIN", "RSA PRIVATE KEY");
    let footer = format!("-----{} {}-----", "END", "RSA PRIVATE KEY");
    let body = "MIIEowIBAAKCAQEA0123456789abcdefghijklmnopqrstuvwxyzABCDEF\n".repeat(body_lines);
    format!("{header}\n{body}{footer}\n")
}

fn assert_report_parity(report: Value, window: usize, label: &str) {
    let expected = reference_process_output_for_model(report.clone(), window);
    let actual = process_output_for_model(report, window);
    assert_eq!(actual, expected, "parity mismatch for {label}");
}

#[test]
fn parity_normal_and_large_ansi_logs_across_windows() {
    let line = "\x1b[32m   Compiling\x1b[0m hermes_worker v1.0.0 (/workspace/crates/worker)\n";
    let log_200k = line.repeat(200_000 / line.len());
    let plain_20k = "plain log line without escapes 0123456789\n".repeat(500);
    let gh = synthetic_gh_token();
    let log_1m_head_secret = format!("LEAK {gh}\n{}", line.repeat(1_048_576 / line.len()));

    for (label, text, window) in [
        ("200k-preview", &log_200k, PROCESS_PREVIEW_BYTES),
        ("200k-wait", &log_200k, PROCESS_WAIT_OUTPUT_BYTES),
        ("200k-zero", &log_200k, 0),
        ("200k-full", &log_200k, usize::MAX),
        ("plain-20k", &plain_20k, PROCESS_PREVIEW_BYTES),
        ("1m-head-secret", &log_1m_head_secret, PROCESS_PREVIEW_BYTES),
    ] {
        let report = json!({
            "session_id": "proc_001",
            "status": "running",
            "output_preview": text,
            "sessions": [{"output": text, "command": "\x1b[31mAPI_KEY=hidden\x1b[0m"}],
            "meta": {"ok": true, "count": 3, "empty": null},
        });
        assert_report_parity(report, window, label);
    }
}

#[test]
fn parity_single_line_secrets_straddling_window_and_cut_boundaries() {
    let prefix = "ok step line 0123456789abcdefghijklmnopqrstuvwxyz\n".repeat(300);
    let gh = synthetic_gh_token();
    let sk = synthetic_sk_token();
    let assign = format!("API_KEY={}", "s".repeat(120));
    let ansi_assign = format!(
        "\x1b[31mAPI_\x1b[0m\x1b[32mKEY\x1b[0m=\x1b[33m{}\x1b[0m",
        "z".repeat(90)
    );

    for (name, secret_line) in [
        ("assign", assign),
        ("ansi-assign", ansi_assign),
        ("bare-gh", format!("token {gh} end")),
        ("bare-sk", format!("key {sk} end")),
    ] {
        for tail_pad in [0usize, 10, 950, 1_000, 1_050, 3_000, 3_100] {
            let tail = "t".repeat(tail_pad);
            let text = format!("{prefix}{secret_line}\n{tail}\n");
            let actual = process_output_for_model(
                json!({"output_preview": text.clone()}),
                PROCESS_PREVIEW_BYTES,
            );
            assert!(!actual.contains(&gh), "{name}/{tail_pad} leaked gh");
            assert!(!actual.contains(&sk), "{name}/{tail_pad} leaked sk");
            assert_report_parity(
                json!({"output_preview": text}),
                PROCESS_PREVIEW_BYTES,
                &format!("{name}-{tail_pad}"),
            );
        }
    }
}

#[test]
fn parity_extreme_secret_shrinkage_retries_and_recovers_preceding_context() {
    let prefix = "context line before giant secret 0123456789\n".repeat(400);
    let giant_secret = format!("API_KEY={}\n", "v".repeat(10_000));
    let text = format!("{prefix}{giant_secret}done\n");
    assert_report_parity(
        json!({"output": text}),
        PROCESS_PREVIEW_BYTES,
        "giant-secret-retry",
    );

    // Exhaust retry budget: nearly the entire buffer is one huge secret line.
    let mostly_secret = format!("lead\nAPI_KEY={}\ntail\n", "q".repeat(14_000));
    assert_report_parity(
        json!({"output": mostly_secret}),
        PROCESS_PREVIEW_BYTES,
        "giant-secret-full-fallback",
    );
}

#[test]
fn parity_heavy_ansi_inflation_and_all_escape_families() {
    let prefix = "visible pre-inflation line 0123456789abcdef\n".repeat(250);
    let color_storm = "\x1b[38;2;255;128;0m\x1b[48;2;0;12;34m".repeat(40);
    let osc_link = "\x1b]8;;https://example.invalid/long/path/segment\x07x\x1b]8;;\x1b\\";
    let heavy_line = format!("{color_storm}{osc_link}\n");
    let inflated = format!("{prefix}{}", heavy_line.repeat(40));
    assert_report_parity(
        json!({"output_preview": inflated}),
        PROCESS_PREVIEW_BYTES,
        "heavy-ansi-inflation",
    );

    // Exercise CSI intermediate/truncated, OSC BEL/ST/C1-ST/cancelled/unterminated,
    // DCS/APC, 2-byte ESC, lone trailing ESC, C1 CSI/OSC/DCS/other, and non-C1 0xC2 UTF-8.
    let mixed = concat!(
        "\x1b[0 q\x1b[31",
        "\n\x1b]0;a\x07\x1b]0;b\x1b\\\x1b]0;c\u{9c}\x1b]0;d\x1b[0m\x1b]0;open",
        "\n\x1bPfoo\x1b\\\x1b_bar\u{9c}\x1b7\u{9b}31m\u{9d}0;t\x07\u{90}d\x1b\\\u{85}\u{a9}\x1b\n"
    );
    let mixed_big = format!("{prefix}{}", mixed.repeat(60));
    assert_report_parity(
        json!({"output_preview": mixed_big}),
        PROCESS_PREVIEW_BYTES,
        "all-ansi-families",
    );
}

#[test]
fn parity_multiline_ansi_sequences_across_cut_boundary() {
    let prefix = "line before multiline escape 0123456789abcdef\n".repeat(250);
    let body = "hidden inside escape 0123456789abcdef\n".repeat(120);
    for (name, opener, closer) in [
        ("osc-bel", "\x1b]0;title\n", "\x07"),
        ("apc-7bit-st", "\x1b_apc\n", "\x1b\\"),
        ("dcs-8bit-st", "\x1bPdcs\n", "\u{9c}"),
    ] {
        let text = format!("{prefix}{opener}{body}{closer}visible_after\n");
        assert_report_parity(json!({"output_preview": text}), PROCESS_PREVIEW_BYTES, name);
    }
}

#[test]
fn safe_redaction_boundary_rejects_equals_and_blank_edge_cases() {
    assert_eq!(find_safe_redaction_boundary("\n\nok\nnext"), Some(5));
    assert_eq!(
        find_safe_redaction_boundary("API_KEY =\n\nval\nnext"),
        Some(15)
    );
    assert_eq!(
        find_safe_redaction_boundary("API_KEY\n\n=val\nnext"),
        Some(14)
    );
    assert_eq!(find_safe_redaction_boundary("ok\n   \n"), Some(3));
    assert_eq!(find_safe_redaction_boundary("=\n=\n"), None);

    let prefix = "normal log entry 0123456789abcdefghijklmnop\n".repeat(250);
    let ws_tail = format!("{prefix}ok\n{}", "   \n".repeat(400));
    assert_report_parity(
        json!({"output_preview": ws_tail}),
        PROCESS_PREVIEW_BYTES,
        "whitespace-tail",
    );
    let all_eq = format!("{prefix}{}", "=\n".repeat(4_000));
    assert_report_parity(
        json!({"output_preview": all_eq}),
        PROCESS_PREVIEW_BYTES,
        "all-equals-lines",
    );
}

#[test]
fn parity_multiline_secret_assignments_around_boundary() {
    let prefix = "normal log entry 0123456789abcdefghijklmnop\n".repeat(250);
    let secret = format!("top_{}_val", "x".repeat(24));
    let tail = "after line 0123456789abcdef\n".repeat(35);
    let tail_cut = "after line 0123456789abcdef\n".repeat(110);

    for (name, bridge) in [
        ("eq-newline", format!("API_KEY =\n{secret}\n")),
        ("eq-blank-lines", format!("API_KEY =\n\n\n{secret}\n")),
        ("newline-eq", format!("API_KEY\n={secret}\n")),
        ("blank-newline-eq", format!("API_KEY\n\n={secret}\n")),
        ("chained-eq", format!("API_KEY =\nTOKEN=\n{secret}\n")),
    ] {
        for (suffix_tag, suffix) in [("near-window", &tail), ("near-cut", &tail_cut)] {
            let text = format!("{prefix}{bridge}{suffix}");
            assert_report_parity(
                json!({"output_preview": text}),
                PROCESS_PREVIEW_BYTES,
                &format!("{name}-{suffix_tag}"),
            );
        }
    }
}

#[test]
fn parity_multiline_pem_blocks_head_boundary_and_tail() {
    let prefix = "build step output line 0123456789abcdef\n".repeat(300);
    let pem_short = synthetic_pem_block(6);
    let pem_long = synthetic_pem_block(30);
    let tail_400 = "post pem line 0123456789abcdef\n".repeat(13);

    for (name, text) in [
        ("pem-at-head", format!("{pem_short}{prefix}")),
        (
            "pem-straddling-window",
            format!("{prefix}{pem_short}{tail_400}"),
        ),
        ("pem-at-tail", format!("{prefix}{pem_long}")),
    ] {
        assert_report_parity(json!({"output_preview": text}), PROCESS_PREVIEW_BYTES, name);
    }
}

#[test]
fn parity_fallbacks_utf8_crlf_and_non_string_output_fields() {
    let giant_single_line = format!("API_KEY={}", "a".repeat(12_000));
    assert_report_parity(
        json!({"output": giant_single_line}),
        PROCESS_PREVIEW_BYTES,
        "single-giant-line-secret",
    );

    let leading_nl_fallback = format!("\n{}", "x".repeat(10_000));
    assert_report_parity(
        json!({"output": leading_nl_fallback}),
        PROCESS_PREVIEW_BYTES,
        "leading-newline-fallback",
    );

    let utf8_crlf = format!(
        "{}caf\u{e9} \u{1f680}\r\n",
        "r\u{e9}sum\u{e9} line 0123456789\r\n".repeat(400)
    );
    assert_report_parity(
        json!({"output_preview": utf8_crlf}),
        PROCESS_PREVIEW_BYTES,
        "utf8-crlf-boundary",
    );

    let non_string_output = json!({
        "output": ["\x1b[31mwarn\x1b[0m", "API_KEY=secretvalue"],
        "output_preview": {"nested": "\x1b[32mok\x1b[0m"},
    });
    assert_report_parity(
        non_string_output,
        PROCESS_PREVIEW_BYTES,
        "non-string-output",
    );
}

struct StaticOutputBackend {
    output: CommandOutput,
}

#[async_trait]
impl TerminalBackend for StaticOutputBackend {
    async fn execute_command(
        &self,
        _cmd: &str,
        _timeout: Option<u64>,
        _workdir: Option<&str>,
        _bg: bool,
        _pty: bool,
    ) -> Result<CommandOutput, AgentError> {
        Ok(self.output.clone())
    }
    async fn execute_command_with_stdin(
        &self,
        _cmd: &str,
        _timeout: Option<u64>,
        _workdir: Option<&str>,
        _bg: bool,
        _pty: bool,
        _stdin_data: Option<&str>,
    ) -> Result<CommandOutput, AgentError> {
        Ok(self.output.clone())
    }
    async fn read_file(
        &self,
        _p: &str,
        _o: Option<u64>,
        _l: Option<u64>,
    ) -> Result<String, AgentError> {
        Ok(String::new())
    }
    async fn write_file(&self, _p: &str, _c: &str) -> Result<(), AgentError> {
        Ok(())
    }
    async fn file_exists(&self, _p: &str) -> Result<bool, AgentError> {
        Ok(true)
    }
}

#[test]
fn execute_in_single_pass_matches_verification_and_display_outputs() {
    let _lock = lock_env();
    let _yolo = EnvGuard::remove("HERMES_YOLO_MODE");
    let _sudo = EnvGuard::remove("SUDO_PASSWORD");
    let _session = EnvGuard::remove("HERMES_SESSION_KEY");
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname='t'\nversion='0.1.0'\n",
    )
    .unwrap();
    let _home = EnvGuard::set("HERMES_HOME", home.to_str().unwrap());
    let _rec = EnvGuard::set("HERMES_RECORD_VERIFICATION_EVIDENCE_IN_TESTS", "1");

    let gh = synthetic_gh_token();
    let output = CommandOutput {
        exit_code: 2,
        stdout: format!("\x1b[32mok\x1b[0m\nAPI_KEY=hidden\n{gh}\n"),
        stderr: "\x1b[31merr\x1b[0m\n".to_string(),
    };
    let handler = TerminalHandler::new(Arc::new(StaticOutputBackend {
        output: output.clone(),
    }));
    let rendered = block_on(handler.execute(json!({
        "command": "cargo test -p hermes-tools",
        "workdir": repo,
        "session_id": "single-pass-sid"
    })))
    .unwrap();

    assert_eq!(
        rendered,
        format_command_output_for_command("cargo test -p hermes-tools", &output)
    );
    let status =
        crate::verification_evidence::verification_status(Some("single-pass-sid"), Some(&repo));
    assert_eq!(status.status, "failed");
    let preview = status.evidence.expect("recorded evidence").output_preview;
    assert_eq!(preview, format_command_output(&output));
    assert!(!preview.contains(&gh));
    assert!(!preview.contains("hidden"));
}

#[test]
fn format_command_output_handles_empty_and_ansi_only_streams() {
    for empty_case in [
        CommandOutput {
            exit_code: 0,
            stdout: "\x1b[0m".to_string(),
            stderr: String::new(),
        },
        CommandOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        },
    ] {
        assert_eq!(format_command_output(&empty_case), "[exit code: 0]");
    }
    let backend = StaticOutputBackend {
        output: CommandOutput {
            exit_code: 0,
            stdout: "ok".to_string(),
            stderr: String::new(),
        },
    };
    assert_eq!(
        block_on(backend.execute_command("noop", None, None, false, false))
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(block_on(backend.read_file("a", None, None)).unwrap(), "");
    block_on(backend.write_file("a", "b")).unwrap();
    assert!(block_on(backend.file_exists("a")).unwrap());
}
