// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};

use serde::de::{DeserializeSeed, IntoDeserializer, Visitor};

use super::{
    inspect_snapshot_file_with_threshold, inspect_snapshot_integrity,
    inspect_snapshot_reader_with_threshold, parse_snapshot_reader, parse_snapshot_str,
    JsonKeyMapper, JsonLenientVisitor, SnapshotRootMode, Utf8ValidatingReader,
    SNAPSHOT_STREAM_THRESHOLD_BYTES,
};

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl<'a> ChunkedReader<'a> {
    fn new(data: &'a [u8], chunk_size: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk_size,
        }
    }
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = &self.data[self.pos..];
        let count = remaining.len().min(buf.len()).min(self.chunk_size);
        buf[..count].copy_from_slice(&remaining[..count]);
        self.pos += count;
        Ok(count)
    }
}

struct FailingReader;

impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated io error",
        ))
    }
}

pub(super) fn write_snapshot_file(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write snapshot file");
    path
}

pub(super) fn build_json_snapshot(session_id: &str, msg_count: usize, pad_len: usize) -> String {
    let pad = "a".repeat(pad_len);
    let mut out = String::with_capacity(64 + msg_count * (pad_len + 48));
    out.push_str(r#"{"session_info":{"session_id":""#);
    out.push_str(session_id);
    out.push_str(r#"","extra":123},"metadata":{"tags":["a","b"]},"messages":["#);
    for idx in 0..msg_count {
        if idx > 0 {
            out.push(',');
        }
        let role = if idx % 2 == 0 { "user" } else { "assistant" };
        out.push_str(r#"{"role":""#);
        out.push_str(role);
        out.push_str(r#"","content":"m "#);
        out.push_str(&pad);
        out.push_str(r#""}"#);
    }
    out.push_str("]}");
    out
}

#[test]
fn streaming_parser_matches_dom_semantics_for_canonical_and_duplicate_fields() {
    let cases = [
        (
            r#"{"session_info":{"session_id":"sid-1","other":true},"extra":[1,{"k":"v"}],"messages":[{"role":"user"},{"role":"assistant"}]}"#,
            true,
            None,
            Some("sid-1"),
            2usize,
        ),
        (r#"{"messages":[]}"#, true, None, None, 0),
        (
            r#"{"session_info":{"session_id":"s-esc-\"ok\""},"messages":[1]}"#,
            true,
            None,
            Some("s-esc-\"ok\""),
            1,
        ),
        (
            r#"{"session_info":{"session_id":"first","session_id":"second"},"messages":[1,2],"messages":[3]}"#,
            true,
            None,
            Some("second"),
            1,
        ),
        (
            r#"{"session_info":{"session_id":"old"},"session_info":{},"messages":[1]}"#,
            true,
            None,
            None,
            1,
        ),
        (
            r#"{"session_info":{"session_id":"only-id"}}"#,
            false,
            Some("missing_messages_array"),
            Some("only-id"),
            0,
        ),
        (
            r#"{"messages":[1,2],"messages":"not-an-array"}"#,
            false,
            Some("missing_messages_array"),
            None,
            0,
        ),
    ];
    for (raw, valid, reason, sid, msgs) in cases {
        let from_str = parse_snapshot_str(raw);
        let from_reader = parse_snapshot_reader(Cursor::new(raw.as_bytes()));
        assert_eq!(from_str, from_reader, "str vs reader mismatch for {raw}");
        assert_eq!(from_str.valid, valid, "{raw}");
        assert_eq!(from_str.reason.as_deref(), reason, "{raw}");
        assert_eq!(from_str.session_id.as_deref(), sid, "{raw}");
        assert_eq!(from_str.message_count, msgs, "{raw}");
    }
}

#[test]
fn streaming_parser_handles_every_non_matching_json_value_type() {
    let all_types = [
        "true",
        "-42",
        "42",
        "3.5",
        "\"text\"",
        "null",
        "[1,2]",
        r#"{"k":1}"#,
    ];
    for val in all_types {
        let root_res = parse_snapshot_str(val);
        assert!(!root_res.valid, "root {val}");
        assert_eq!(root_res.reason.as_deref(), Some("missing_messages_array"));

        let bad_msgs = format!(r#"{{"session_info":{{"session_id":"s"}},"messages":{val}}}"#);
        let msgs_res = parse_snapshot_str(&bad_msgs);
        if val == "[1,2]" {
            assert!(msgs_res.valid);
            assert_eq!(msgs_res.message_count, 2);
        } else {
            assert!(!msgs_res.valid, "messages {val}");
            assert_eq!(msgs_res.reason.as_deref(), Some("missing_messages_array"));
            assert_eq!(msgs_res.session_id.as_deref(), Some("s"));
        }

        let bad_info = format!(r#"{{"session_info":{val},"messages":[1]}}"#);
        let info_res = parse_snapshot_str(&bad_info);
        assert!(info_res.valid, "session_info {val}");
        assert_eq!(info_res.session_id, None, "session_info {val}");

        let bad_sid = format!(r#"{{"session_info":{{"session_id":{val}}},"messages":[1]}}"#);
        let sid_res = parse_snapshot_str(&bad_sid);
        assert!(sid_res.valid, "session_id {val}");
        let expected_sid = (val == "\"text\"").then_some("text");
        assert_eq!(sid_res.session_id.as_deref(), expected_sid);
    }

    let err = JsonLenientVisitor::<SnapshotRootMode>(std::marker::PhantomData)
        .visit_bytes::<serde_json::Error>(&[])
        .err()
        .expect("bytes rejected by lenient JSON visitor");
    assert!(err.to_string().contains("any JSON value"), "{err}");

    let key_err = JsonKeyMapper(|key: &str| key.len())
        .deserialize(1u32.into_deserializer())
        .map_err(|e: serde_json::Error| e)
        .expect_err("non-string key rejected");
    assert!(key_err.to_string().contains("JSON object key"), "{key_err}");
}

#[test]
fn corrupted_truncated_and_trailing_garbage_snapshots_are_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bad_inputs = [
        "",
        "{",
        r#"{"session_info":{"session_id":"s1"},"messages":[{"role":"user","content":"ok"}] trailing"#,
        r#"{"session_info":{"session_id":"s1"},"messages":[{"role":"user","content":"ok"}]} GARBAGE"#,
        r#"{"session_info":{"session_id":"s1"},"messages":[{"role":"user","content":"ok"}],"broken":["#,
        r#"{"session_info":{"session_id":"s1"},"messages":[{"role":"user","content":"ok"}]}"#
            .trim_end_matches('}'),
    ];
    for (idx, body) in bad_inputs.iter().enumerate() {
        let path = write_snapshot_file(dir.path(), &format!("bad-{idx}.json"), body);
        let from_file = inspect_snapshot_integrity(&path);
        let from_stream = parse_snapshot_reader(Cursor::new(body.as_bytes()));
        assert!(!from_file.valid, "file must reject input #{idx}: {body}");
        assert!(
            !from_stream.valid,
            "stream must reject input #{idx}: {body}"
        );
        assert!(
            from_file
                .reason
                .as_deref()
                .unwrap_or_default()
                .starts_with("json_invalid"),
            "input #{idx}: {:?}",
            from_file.reason
        );
        assert_eq!(from_file.message_count, 0);
        assert!(from_file.session_id.is_none());
    }

    let mut invalid_utf8 =
        br#"{"session_info":{"session_id":"u"},"messages":[{"content":""#.to_vec();
    invalid_utf8.extend_from_slice(&[0xff, 0xfe]);
    invalid_utf8.extend_from_slice(br#""}]}"#);
    let invalid_path = dir.path().join("bad-utf8.json");
    fs::write(&invalid_path, &invalid_utf8).expect("write invalid utf8");
    let buffered_res = inspect_snapshot_integrity(&invalid_path);
    assert!(!buffered_res.valid);
    assert!(buffered_res
        .reason
        .as_deref()
        .unwrap_or_default()
        .starts_with("read_failed"));

    let streamed_res = parse_snapshot_reader(Cursor::new(invalid_utf8.as_slice()));
    assert!(!streamed_res.valid);
    assert!(streamed_res
        .reason
        .as_deref()
        .unwrap_or_default()
        .starts_with("read_failed"));
}

#[test]
fn utf8_validating_reader_handles_multibyte_boundaries_and_rejects_bad_bytes() {
    let sample = r#"{"session_info":{"session_id":"é€🚀"},"messages":[{"c":"café €10 🚀 end"}]}"#;
    for chunk_size in 1..=5 {
        let mut reader =
            Utf8ValidatingReader::new(ChunkedReader::new(sample.as_bytes(), chunk_size));
        assert_eq!(reader.read(&mut []).expect("empty read"), 0);
        let mut out = Vec::new();
        reader
            .read_to_end(&mut out)
            .expect("valid utf8 across chunks");
        assert_eq!(out, sample.as_bytes(), "chunk_size={chunk_size}");
    }

    let mut one = [0u8; 1];
    let mut rest = [0u8; 2];
    let mut bad_after_complete = Utf8ValidatingReader::new(Cursor::new(b"\xc3\xa9\xff"));
    assert_eq!(bad_after_complete.read(&mut one).expect("first byte"), 1);
    let err = bad_after_complete
        .read(&mut rest)
        .expect_err("trailing invalid byte after completed char");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let mut bad_cont = Utf8ValidatingReader::new(Cursor::new(b"\xc3 "));
    assert_eq!(bad_cont.read(&mut one).expect("first byte"), 1);
    let err = bad_cont
        .read(&mut one)
        .expect_err("invalid continuation byte");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let mut trunc = Utf8ValidatingReader::new(Cursor::new(b"\xf0\x9f"));
    let mut out = Vec::new();
    let err = trunc
        .read_to_end(&mut out)
        .expect_err("truncated utf8 at eof");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let io_res = inspect_snapshot_reader_with_threshold(FailingReader, 0, &mut Vec::new(), 64);
    assert!(!io_res.valid);
    assert!(io_res
        .reason
        .as_deref()
        .unwrap_or_default()
        .starts_with("read_failed"));

    let grown = build_json_snapshot("grown-sid", 3, 24);
    let mut scratch = Vec::new();
    let grown_res =
        inspect_snapshot_reader_with_threshold(Cursor::new(grown.as_bytes()), 0, &mut scratch, 16);
    assert!(grown_res.valid);
    assert_eq!(grown_res.session_id.as_deref(), Some("grown-sid"));
    assert_eq!(grown_res.message_count, 3);
}

#[test]
fn huge_single_snapshot_streams_with_bounded_memory_and_detects_tail_corruption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let payload = build_json_snapshot("huge-10m", 10_500, 1_000);
    assert!(
        payload.len() as u64 > 10 * 1024 * 1024
            && payload.len() as u64 > SNAPSHOT_STREAM_THRESHOLD_BYTES,
        "payload should exceed 10 MiB, got {} bytes",
        payload.len()
    );
    let good_path = write_snapshot_file(dir.path(), "huge-10m.json", &payload);
    let good = inspect_snapshot_integrity(&good_path);
    assert!(good.valid, "huge valid snapshot failed: {:?}", good.reason);
    assert_eq!(good.session_id.as_deref(), Some("huge-10m"));
    assert_eq!(good.message_count, 10_500);

    let mut corrupt = payload;
    corrupt.push_str(" CORRUPT_TAIL");
    let bad_path = write_snapshot_file(dir.path(), "huge-bad.json", &corrupt);
    let bad = inspect_snapshot_integrity(&bad_path);
    assert!(!bad.valid);
    assert!(bad
        .reason
        .as_deref()
        .unwrap_or_default()
        .starts_with("json_invalid"));
    assert_eq!(bad.message_count, 0);

    let small_path = write_snapshot_file(
        dir.path(),
        "small.json",
        r#"{"session_info":{"session_id":"small"},"messages":[{}]}"#,
    );
    let small_file = fs::File::open(&small_path).expect("open small");
    let small_res = inspect_snapshot_file_with_threshold(&small_file, &mut Vec::new(), 4);
    assert!(small_res.valid);
    assert_eq!(small_res.message_count, 1);
}
