// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

fn event_labels(events: &[AcpEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .map(|e| (e.session_id.clone(), e.text.clone().unwrap_or_default()))
        .collect()
}

#[test]
fn event_sink_preserves_global_order_across_partial_session_drains() {
    let sink = EventSink::new(16);
    assert!(sink.drain_all().is_empty());
    assert!(sink.drain_for_session("missing").is_empty());

    sink.push(AcpEvent::message_delta("s1", "a1"));
    sink.push(AcpEvent::message_delta("s2", "b1"));
    sink.push(AcpEvent::message_delta("s1", "a2"));
    sink.push(AcpEvent::message_delta("s3", "c1"));
    sink.push(AcpEvent::message_delta("s2", "b2"));

    assert_eq!(sink.len(), 5);
    assert!(!sink.is_empty());

    let s2 = sink.drain_for_session("s2");
    assert_eq!(
        event_labels(&s2),
        vec![("s2".into(), "b1".into()), ("s2".into(), "b2".into())]
    );
    assert!(sink.drain_for_session("s2").is_empty());
    assert_eq!(sink.len(), 3);

    sink.push(AcpEvent::message_delta("s2", "b3"));
    let all = sink.drain_all();
    assert_eq!(
        event_labels(&all),
        vec![
            ("s1".into(), "a1".into()),
            ("s1".into(), "a2".into()),
            ("s3".into(), "c1".into()),
            ("s2".into(), "b3".into()),
        ]
    );
    assert!(sink.is_empty());
    assert_eq!(sink.len(), 0);
}

#[test]
fn event_sink_evicts_globally_oldest_and_handles_zero_and_one_capacity() {
    let zero = EventSink::new(0);
    zero.push(AcpEvent::thinking("s1", "dropped"));
    assert!(zero.is_empty());
    assert!(zero.drain_all().is_empty());
    assert!(zero.drain_for_session("s1").is_empty());

    let one = EventSink::new(1);
    one.push(AcpEvent::thinking("s1", "first"));
    one.push(AcpEvent::thinking("s2", "second"));
    assert_eq!(one.len(), 1);
    assert!(one.drain_for_session("s1").is_empty());
    assert_eq!(
        event_labels(&one.drain_for_session("s2")),
        vec![("s2".into(), "second".into())]
    );
    assert!(one.is_empty());

    let sink = EventSink::new(3);
    sink.push(AcpEvent::thinking("s1", "a1"));
    sink.push(AcpEvent::thinking("s2", "b1"));
    sink.push(AcpEvent::thinking("s1", "a2"));
    sink.push(AcpEvent::thinking("s3", "c1"));
    sink.push(AcpEvent::thinking("s3", "c2"));
    assert_eq!(sink.len(), 3);
    assert!(sink.drain_for_session("s2").is_empty());
    assert_eq!(
        event_labels(&sink.drain_all()),
        vec![
            ("s1".into(), "a2".into()),
            ("s3".into(), "c1".into()),
            ("s3".into(), "c2".into()),
        ]
    );
}

#[test]
fn event_sink_matches_vecdeque_oracle_under_interleaved_operations() {
    let sessions = ["s0", "s1", "s2", "s3", "s4"];
    for cap in [0usize, 1, 2, 5, 16] {
        let sink = EventSink::new(cap);
        let mut oracle: VecDeque<(String, String)> = VecDeque::new();
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ (cap as u64);
        for step in 0..300u64 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let op = (state >> 32) % 10;
            let sid = sessions[((state >> 16) as usize) % sessions.len()];
            if op < 6 {
                let text = format!("ev-{step}");
                sink.push(AcpEvent::message_delta(sid, &text));
                oracle.push_back((sid.to_string(), text));
                while oracle.len() > cap {
                    oracle.pop_front();
                }
            } else if op < 9 {
                let actual = event_labels(&sink.drain_for_session(sid));
                let (expected, remaining): (Vec<_>, Vec<_>) =
                    oracle.drain(..).partition(|(s, _)| s == sid);
                oracle = VecDeque::from(remaining);
                assert_eq!(actual, expected, "cap={cap} step={step} sid={sid}");
            } else {
                let actual = event_labels(&sink.drain_all());
                let expected: Vec<_> = oracle.drain(..).collect();
                assert_eq!(actual, expected, "cap={cap} step={step} drain_all");
            }
            assert_eq!(sink.len(), oracle.len(), "cap={cap} step={step}");
            assert_eq!(sink.is_empty(), oracle.is_empty(), "cap={cap} step={step}");
            let guard = sink.events.lock_or_recover();
            assert!(guard.slots.len() <= cap, "slots must stay bounded by cap");
        }
    }
}

#[test]
fn event_sink_concurrent_multi_session_drains_preserve_fifo() {
    use std::sync::Arc;
    use std::thread;

    let sink = Arc::new(EventSink::new(2048));
    let session_count = 8usize;
    let per_session = 80usize;

    let producers: Vec<_> = (0..session_count)
        .map(|s| {
            let sink = Arc::clone(&sink);
            thread::spawn(move || {
                let sid = format!("sess-{s}");
                for i in 0..per_session {
                    sink.push(AcpEvent::message_delta(&sid, &format!("{i}")));
                }
            })
        })
        .collect();
    for handle in producers {
        handle.join().expect("producer thread");
    }

    assert_eq!(sink.len(), session_count * per_session);
    for s in 0..session_count {
        let sid = format!("sess-{s}");
        let drained = sink.drain_for_session(&sid);
        let texts: Vec<String> = drained
            .into_iter()
            .map(|e| e.text.unwrap_or_default())
            .collect();
        let expected: Vec<String> = (0..per_session).map(|i| i.to_string()).collect();
        assert_eq!(texts, expected, "FIFO order for {sid}");
    }
    assert!(sink.is_empty());
}
