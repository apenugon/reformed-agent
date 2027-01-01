// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::*;
use crate::bedrock::tool_id_repair::{BedrockStreamState, ToolUseIdRemapper};

fn bitwise_crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn push_str_header(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.push(7);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn build_frame(headers: &[u8], payload: &[u8]) -> Vec<u8> {
    let total_len = (16 + headers.len() + payload.len()) as u32;
    let headers_len = headers.len() as u32;
    let mut frame = Vec::with_capacity(total_len as usize);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&headers_len.to_be_bytes());
    let prelude_crc = crc32_ieee(&frame[..8]);
    frame.extend_from_slice(&prelude_crc.to_be_bytes());
    frame.extend_from_slice(headers);
    frame.extend_from_slice(payload);
    let message_crc = crc32_ieee(&frame);
    frame.extend_from_slice(&message_crc.to_be_bytes());
    frame
}

fn text_delta_frame(text: &str) -> Vec<u8> {
    let mut headers = Vec::new();
    push_str_header(&mut headers, ":message-type", "event");
    push_str_header(&mut headers, ":event-type", "contentBlockDelta");
    let payload = json!({
        "contentBlockDelta": {
            "contentBlockIndex": 0,
            "delta": { "text": text }
        }
    });
    build_frame(&headers, payload.to_string().as_bytes())
}

#[test]
fn crc32_ieee_matches_bitwise_reference_across_lengths_and_bytes() {
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32_ieee(&[0u8; 32]), bitwise_crc32_ieee(&[0u8; 32]));
    assert_eq!(crc32_ieee(&[0xffu8; 32]), bitwise_crc32_ieee(&[0xffu8; 32]));

    for len in [
        0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257, 1024,
        4099,
    ] {
        let data: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(31)).wrapping_add(17) & 0xff) as u8)
            .collect();
        assert_eq!(crc32_ieee(&data), bitwise_crc32_ieee(&data), "len={len}");
    }

    for byte in 0u8..=255u8 {
        assert_eq!(crc32_ieee(&[byte]), bitwise_crc32_ieee(&[byte]));
        let five = [0x12, 0x34, 0x56, 0x78, byte];
        assert_eq!(crc32_ieee(&five), bitwise_crc32_ieee(&five));
    }
}

#[test]
fn event_stream_buffer_compaction_obeys_half_threshold_and_empty_reset() {
    let mut buf = AwsEventStreamBuffer::default();
    assert!(buf.is_empty());
    assert_eq!(buf.len(), 0);
    buf.compact_if_needed();
    assert_eq!(buf.start, 0);

    let data: Vec<u8> = (0u8..100).collect();
    buf.extend_from_slice(&data);
    buf.start = 40;
    assert_eq!(buf.len(), 60);
    assert!(!buf.is_empty());
    buf.compact_if_needed();
    assert_eq!(buf.start, 40);
    assert_eq!(buf.bytes.len(), 100);
    assert_eq!(buf.pending(), &data[40..]);

    buf.start = 50;
    buf.compact_if_needed();
    assert_eq!(buf.start, 0);
    assert_eq!(buf.bytes, data[50..]);

    buf.start = 30;
    buf.compact_if_needed();
    assert_eq!(buf.start, 0);
    assert_eq!(buf.bytes, data[80..]);

    buf.start = 15;
    buf.extend_from_slice(&[200, 201]);
    assert_eq!(buf.start, 0);
    assert_eq!(buf.bytes, [&data[95..], &[200, 201]].concat());

    buf.start = buf.bytes.len();
    assert!(buf.is_empty());
    buf.compact_if_needed();
    assert_eq!(buf.start, 0);
    assert!(buf.bytes.is_empty());
}

#[test]
fn frame_boundaries_match_for_vec_and_cursor_buffer() {
    let mut short_vec = vec![0u8; 11];
    assert!(take_aws_event_stream_message(&mut short_vec)
        .expect("short vec")
        .is_none());

    let mut bad_len = vec![0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0];
    let err = take_aws_event_stream_message(&mut bad_len).expect_err("short total_len");
    assert!(err.to_string().contains("frame length: 8"));
    assert_eq!(bad_len.len(), 12);

    let mut bad_headers = vec![0u8; 16];
    bad_headers[3] = 16;
    bad_headers[7] = 1;
    let err = take_aws_event_stream_message(&mut bad_headers).expect_err("oversized headers");
    assert!(err.to_string().contains("headers length: 1"));
    assert_eq!(bad_headers.len(), 16);

    let min_frame = build_frame(&[], b"");
    assert_eq!(min_frame.len(), 16);
    let mut vec_buf = min_frame.clone();
    let owned = take_aws_event_stream_message(&mut vec_buf)
        .expect("min vec")
        .expect("min frame");
    assert!(owned.payload.is_empty());
    assert!(vec_buf.is_empty());

    let mut cursor_buf = AwsEventStreamBuffer::default();
    cursor_buf.extend_from_slice(&min_frame);
    let borrowed = take_aws_event_stream_message(&mut cursor_buf)
        .expect("min cursor")
        .expect("min frame");
    assert!(borrowed.payload().is_empty());
    assert!(cursor_buf.is_empty());
}

#[test]
fn header_only_and_corrupt_crc_frames_consume_consistently() {
    let mut headers = Vec::new();
    push_str_header(&mut headers, ":event-type", "ping");
    let header_only = build_frame(&headers, b"");
    let mut cursor = AwsEventStreamBuffer::default();
    cursor.extend_from_slice(&header_only);
    {
        let msg = take_aws_event_stream_message(&mut cursor)
            .expect("header only")
            .expect("frame");
        assert_eq!(msg.event_type(), Some("ping"));
        assert!(msg.payload().is_empty());
    }
    assert!(take_aws_event_stream_message(&mut cursor)
        .expect("eof")
        .is_none());
    assert_eq!(cursor.start, 0);

    let mut bad_prelude = build_frame(&[], b"{}");
    bad_prelude[8] ^= 0x01;
    let mut cursor = AwsEventStreamBuffer::default();
    cursor.extend_from_slice(&bad_prelude);
    let err = take_aws_event_stream_message(&mut cursor)
        .err()
        .expect("bad prelude crc");
    assert!(err.to_string().contains("prelude checksum"));
    assert!(cursor.is_empty());

    let mut bad_msg = build_frame(&[], b"{}");
    *bad_msg.last_mut().expect("tail byte") ^= 0x80;
    let mut vec_buf = bad_msg.clone();
    let err = take_aws_event_stream_message(&mut vec_buf).expect_err("bad msg vec");
    assert!(err.to_string().contains("message checksum"));
    assert!(vec_buf.is_empty());

    let mut cursor = AwsEventStreamBuffer::default();
    cursor.extend_from_slice(&bad_msg);
    let err = take_aws_event_stream_message(&mut cursor)
        .err()
        .expect("bad msg cursor");
    assert!(err.to_string().contains("message checksum"));
    assert!(cursor.is_empty());
}

#[test]
fn header_parser_matches_all_ten_value_types_on_both_paths() {
    let mut raw = Vec::new();
    raw.extend_from_slice(&[1, b'a', 0, 1, b'b', 1, 1, b'c', 2, 0xfb]);
    raw.extend_from_slice(&[1, b'd', 3, 0xfe, 0xd4]);
    raw.extend_from_slice(&[1, b'e', 4, 0x00, 0x01, 0x11, 0x70]);
    raw.extend_from_slice(&[1, b'f', 5, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xa0, 0x70]);
    raw.extend_from_slice(&[1, b'g', 8, 0, 0, 0, 0, 0x49, 0x96, 0x02, 0xd2]);
    raw.extend_from_slice(&[1, b'h', 6, 0, 2, 0xab, 0xcd]);
    raw.extend_from_slice(&[1, b'i', 7, 0, 2, b'o', b'k', 1, b'j', 9]);
    raw.extend(0u8..16);
    push_str_header(&mut raw, ":message-type", "event");
    raw.extend_from_slice(&[11]);
    raw.extend_from_slice(b":event-type");
    raw.push(0);
    push_str_header(&mut raw, ":event-type", "contentBlockDelta");

    let owned = parse_aws_event_stream_headers(&raw).expect("owned headers");
    let expected = [
        ("a", "true"),
        ("b", "false"),
        ("c", "-5"),
        ("d", "-300"),
        ("e", "70000"),
        ("f", "-90000"),
        ("g", "1234567890"),
        ("h", "abcd"),
        ("i", "ok"),
        ("j", "000102030405060708090a0b0c0d0e0f"),
    ];
    for (key, value) in expected {
        assert_eq!(owned.get(key).map(String::as_str), Some(value), "key={key}");
    }

    let borrowed = parse_bedrock_event_stream_headers(&raw).expect("borrowed headers");
    assert_eq!(borrowed.message_type.as_deref(), Some("event"));
    assert_eq!(borrowed.event_type.as_deref(), Some("contentBlockDelta"));
}

#[test]
fn header_parser_rejects_malformed_inputs_on_both_paths() {
    for (bad, needle) in [
        (&[0u8][..], "header name"),
        (&[5, b'a'][..], "header name"),
        (&[1, 0xff, 0][..], "header name UTF-8"),
        (&[1, b'a'][..], "header value"),
        (&[1, b'a', 4, 0][..], "header value"),
        (&[1, b'a', 7, 0, 1, 0xff][..], "header UTF-8"),
        (&[1, b'a', 42][..], "Unsupported"),
    ] {
        let owned_err = parse_aws_event_stream_headers(bad).expect_err("owned err");
        let borrowed_err = parse_bedrock_event_stream_headers(bad)
            .err()
            .expect("borrowed err");
        assert!(owned_err.to_string().contains(needle));
        assert!(borrowed_err.to_string().contains(needle));
    }
}

#[test]
fn bedrock_stream_state_handles_burst_drip_and_trailing_bytes() {
    let mut burst = Vec::new();
    for i in 0..64 {
        burst.extend_from_slice(&text_delta_frame(&format!("t{i}-")));
    }
    let mut state = BedrockStreamState::new(ToolUseIdRemapper::new());
    let mut chunks = Vec::new();
    state.push_bytes(&burst, &mut chunks).expect("burst");
    state.finish().expect("clean finish");
    assert_eq!(chunks.len(), 64);

    let mut drip_stream = build_frame(&[], b"");
    drip_stream.extend_from_slice(&text_delta_frame("hi"));
    let mut drip_state = BedrockStreamState::new(ToolUseIdRemapper::new());
    let mut drip_chunks = Vec::new();
    for byte in &drip_stream {
        drip_state
            .push_bytes(&[*byte], &mut drip_chunks)
            .expect("drip byte");
    }
    drip_state.finish().expect("drip finish");
    assert_eq!(drip_chunks.len(), 1);
    assert_eq!(
        drip_chunks[0]
            .delta
            .as_ref()
            .and_then(|d| d.content.as_deref()),
        Some("hi")
    );

    let mut trailing = BedrockStreamState::new(ToolUseIdRemapper::new());
    let mut trailing_chunks = Vec::new();
    trailing
        .push_bytes(&drip_stream[..5], &mut trailing_chunks)
        .expect("partial");
    let err = trailing.finish().expect_err("trailing error");
    assert!(err.to_string().contains("5 trailing bytes"));
}

#[test]
fn bedrock_stream_state_handles_huge_frames_across_chunks() {
    let huge_text = "x".repeat(65_536);
    let huge_frame = text_delta_frame(&huge_text);
    let mut huge_state = BedrockStreamState::new(ToolUseIdRemapper::new());
    let mut huge_chunks = Vec::new();
    huge_state
        .push_bytes(&huge_frame[..1024], &mut huge_chunks)
        .expect("part 1");
    assert!(huge_chunks.is_empty());
    huge_state
        .push_bytes(&huge_frame[1024..32_768], &mut huge_chunks)
        .expect("part 2");
    assert!(huge_chunks.is_empty());
    huge_state
        .push_bytes(&huge_frame[32_768..], &mut huge_chunks)
        .expect("part 3");
    huge_state.finish().expect("huge finish");
    assert_eq!(
        huge_chunks[0]
            .delta
            .as_ref()
            .and_then(|d| d.content.as_deref()),
        Some(huge_text.as_str())
    );
}

#[test]
fn bedrock_stream_state_preserves_chunks_before_corrupt_crc_and_maps_exceptions() {
    let mut mixed = text_delta_frame("before");
    let mut corrupt = text_delta_frame("broken");
    *corrupt.last_mut().expect("crc") ^= 0xff;
    mixed.extend_from_slice(&corrupt);

    let mut state = BedrockStreamState::new(ToolUseIdRemapper::new());
    let mut chunks = Vec::new();
    let err = state.push_bytes(&mixed, &mut chunks).expect_err("corrupt");
    assert!(err.to_string().contains("checksum"));
    assert_eq!(chunks.len(), 1);
    assert_eq!(
        chunks[0].delta.as_ref().and_then(|d| d.content.as_deref()),
        Some("before")
    );

    let mut exc_headers = Vec::new();
    push_str_header(&mut exc_headers, ":message-type", "exception");
    push_str_header(&mut exc_headers, ":event-type", "throttlingException");
    let exc_frame = build_frame(&exc_headers, br#"{"message":"slow down"}"#);
    let exc_err = state
        .push_bytes(&exc_frame, &mut chunks)
        .expect_err("throttle");
    assert!(matches!(exc_err, AgentError::RateLimited { .. }));
}
