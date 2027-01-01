// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

mod requested_read_tests {
    use super::{finalizer_task_focus_requires_retry, Message, ToolCall};
    use hermes_core::FunctionCall;
    use serde_json::json;

    fn read(id: &str, path: &str, data: &str) -> [Message; 2] {
        let call = ToolCall {
            id: id.into(),
            function: FunctionCall {
                name: "read_file".into(),
                arguments: json!({"path": path}).to_string(),
            },
            extra_content: None,
        };
        [
            Message::assistant_with_tool_calls(None, vec![call]),
            Message::tool_result_with_name(id, "read_file", json!({"result": data}).to_string()),
        ]
    }

    fn lookup(request: &str, path: &str, data: &str) -> Vec<Message> {
        let mut messages = vec![Message::user(request)];
        messages.extend(read("read1", path, data));
        messages
    }

    fn retry(messages: &[Message], reply: &str) -> bool {
        finalizer_task_focus_requires_retry(messages, reply, 0)
    }

    #[test]
    fn an_unrelated_read_cannot_supply_the_requested_value() {
        let prompt = "Use read_file on colour.txt. Return only the value.";
        let mut messages = lookup(prompt, "colour.txt", "west=BLUE");
        messages.extend(read("other", "value", "west=GREEN"));
        assert!(retry(&messages, "GREEN"));
        assert!(!retry(&messages, "BLUE"));
        let bare = lookup(
            "Use read_file on VERSION. Reply with just the version.",
            "VERSION",
            "1.2",
        );
        assert!(!retry(&bare, "1.2"));
        let prompt = "Use read_file to check VERSION. Reply with just the version.";
        assert!(!retry(&lookup(prompt, "VERSION", "1.2"), "1.2"));
    }

    #[test]
    fn a_version_in_the_question_is_not_a_second_file() {
        for version in ["v1.2", "1.2.3", "v1.2.3-rc.1", "v1.2.3-rc.1+build.5"] {
            let prompt =
                format!("Use read_file on ./stock.tsv for {version}. Return only the code.");
            let messages = lookup(&prompt, "stock.tsv", &format!("{version},AB-123"));
            assert!(!retry(&messages, "AB-123"), "{version}");
            assert!(retry(&messages, "AB"));
        }
        for file in ["./v1.2", "v1.2.3.tsv", "v1.2"] {
            let prompt = format!("Use read_file on stock.tsv and {file}. Return only the code.");
            let mut messages = lookup(&prompt, "stock.tsv", "AB-123");
            assert!(retry(&messages, "AB-123"), "{file}");
            messages.extend(read("second", file, "stock"));
            assert!(!retry(&messages, "AB-123"), "{file}");
        }
    }

    #[test]
    fn a_list_can_include_files_without_extensions() {
        for (list, first, second) in [
            ("colours.txt and SELECTION", "colours.txt", "SELECTION"),
            ("selection and colours.txt", "colours.txt", "selection"),
            ("colours.txt, 'my selection'", "colours.txt", "my selection"),
            ("colours and selection", "colours", "selection"),
        ] {
            let prompt = format!("Use read_file on {list}. Return only the selected colour.");
            let mut messages = lookup(&prompt, first, "west=BLUE");
            assert!(retry(&messages, "BLUE"), "{list}");
            messages.extend(read("second", second, "chosen=west"));
            assert!(!retry(&messages, "BLUE"), "{list}");
        }
        for instruction in ["return only", "reply with just", "respond with only"] {
            let prompt =
                format!("Use read_file on colours.txt and {instruction} the selected colour.");
            assert!(
                !retry(&lookup(&prompt, "colours.txt", "west=BLUE"), "BLUE"),
                "{instruction}"
            );
        }
        let prompt = "Read colours.txt and SELECTION with read_file. Return only the colour.";
        assert!(retry(&lookup(prompt, "colours.txt", "west=BLUE"), "BLUE"));
    }

    #[test]
    fn follow_up_reads_can_refer_to_files_already_named() {
        for instruction in [
            "Read it",
            "Consult it",
            "Read it again",
            "Read them",
            "Read both",
        ] {
            let prompt =
                format!("Use read_file on colours.txt. {instruction} and return only the colour.");
            let messages = lookup(&prompt, "colours.txt", "west=BLUE");
            assert!(!retry(&messages, "BLUE"), "{instruction}");
            assert!(retry(&messages, "RED"), "{instruction}");
        }
        let prompt = "Use read_file on colours.txt. Read it. Return only the colour.";
        assert!(!retry(&lookup(prompt, "colours.txt", "west=BLUE"), "BLUE"));
        for request in [
            "it and colours.txt",
            "colours.txt and it",
            "colours.txt. Read 'it'",
            "colours.txt. Read ./it",
            "colours.txt. Read the file it",
            "colours.txt. Read it and SELECTION",
            "colours.txt. Read SELECTION",
        ] {
            let prompt = format!("Use read_file on {request}. Return only the colour.");
            assert!(
                retry(&lookup(&prompt, "colours.txt", "west=BLUE"), "BLUE"),
                "{request}"
            );
        }
    }

    #[test]
    fn bare_filenames_still_require_a_completed_read() {
        for name in ["labels.ini", "`label list.ini`"] {
            let prompt = format!(
                "Use read_file on ./selection.txt and {name}. Return only the selected value."
            );
            let mut messages = lookup(&prompt, "./selection.txt", "west=BLUE");
            assert!(retry(&messages, "BLUE"));
            messages.extend(read("other", "Labels.ini", "chosen=west"));
            assert!(retry(&messages, "BLUE"));
            messages.extend(read("labels", name.trim_matches('`'), "chosen=west"));
            assert!(!retry(&messages, "BLUE"));
        }
        let mut messages = lookup("Use read_file on one.ini and two.txt.", "one.ini", "a");
        assert!(retry(&messages, "From one.ini."));
        messages.extend(read("two", "two.txt", "b"));
        assert!(!retry(&messages, "From one.ini."));
    }

    #[test]
    fn punctuation_is_part_of_a_complete_field() {
        let prompt = "Use read_file on ./stock.tsv. Return only the code for 71.";
        for value in ["AB-123", "42.75", "E_17"] {
            let data = format!("17,ABC-012\n71,{value}\n");
            let messages = lookup(prompt, "./stock.tsv", &data);
            assert!(!retry(&messages, value));
            assert!(retry(&messages, "ABC-012"));
            assert!(retry(&messages, &value[..2]));
            assert!(retry(&messages, &format!("{value}.")));
        }
        let cut = "71,AB-123\n\n[... truncated 95 characters ...]\n\n23";
        assert!(retry(&lookup(prompt, "./stock.tsv", cut), "AB-123"));
        assert!(retry(&lookup(prompt, "./stock.tsv", "71,---"), "---"));
    }

    #[test]
    fn a_short_answer_needs_every_requested_file() {
        let request = "Consult ./selection.txt and ./labels.ini with read_file. Return only the selected value.";
        let mut messages = lookup(request, "./labels.ini", "east=\"FOREST\"\nwest=\"BLUE\"");
        assert!(retry(&messages, "BLUE"));
        messages.extend(read("unrelated", "./other/selection.txt", "chosen=west"));
        assert!(retry(&messages, "BLUE"));
        messages.extend(read("selection", "./selection.txt", "chosen=west"));
        assert!(!retry(&messages, "BLUE"));
        assert!(retry(&messages, "BL"));
        assert!(retry(&messages, "MOSS"));
        let mut repeated = messages.clone();
        repeated.extend(read("second", "./labels.ini", "west=BLUE"));
        assert!(!retry(&repeated, "BLUE"));
        messages[2].content = Some(json!({"result": "west=BLUEBELL"}).to_string());
        assert!(retry(&messages, "BLUE"));
    }

    #[test]
    fn a_short_answer_can_be_grounded_in_the_requested_read() {
        let prompt =
            "Use read_file on ./stock.tsv. Which shelf holds item 71? Reply with just the code.";
        let data = "item\tshelf\n170\tRED\n71\tAMBER\n";
        let file = std::env::var_os("TERMINAL_CWD")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().expect("test directory"))
            .join("stock.tsv");
        for path in [
            "./stock.tsv",
            "stock.tsv",
            &file.to_string_lossy().replace('\\', "/"),
        ] {
            let messages = lookup(prompt, path, data);
            for answer in ["AMBER", " AMBER\n"] {
                assert!(!retry(&messages, answer), "{path}: {answer:?}");
            }
            for answer in [
                "RED",
                "AM",
                "BER",
                "amber",
                "AMBER RED",
                "RAIN",
                "It is AMBER.",
            ] {
                assert!(retry(&messages, answer), "{path}: {answer:?}");
            }
        }
        let messages = lookup(
            "Read /reports/key.txt and return only the value.",
            "/reports/key.txt",
            "0123",
        );
        assert!(!retry(&messages, "0123"));
        assert!(retry(&messages, "123"));
    }

    #[test]
    fn a_tool_result_cannot_stand_in_for_an_earlier_call() {
        let prompt = "Use read_file on ./records.csv. Return only the code for 23.";
        let mut messages = lookup(prompt, "./records.csv", "23,BIRCH");
        assert!(!retry(&messages, "BIRCH"));
        messages.swap(1, 2);
        assert!(retry(&messages, "BIRCH"));
        messages.swap(1, 2);
        messages[2].role = super::MessageRole::Assistant;
        assert!(retry(&messages, "BIRCH"));
        messages[2].role = super::MessageRole::Tool;
        messages[1].role = super::MessageRole::System;
        assert!(retry(&messages, "BIRCH"));
        for (id, path) in [("", "./records.csv"), ("ok", " ")] {
            let mut invalid = vec![Message::user(prompt)];
            invalid.extend(read(id, path, "23,BIRCH"));
            assert!(retry(&invalid, "BIRCH"));
        }
    }

    #[test]
    fn a_short_answer_still_needs_a_matching_current_read_and_request() {
        let prompt = "Read ./data/list.txt using read_file. Return only the colour for 27.";
        let data = "27,BLUE\n127,BLACK";
        let mut messages = lookup(prompt, "./data/list.txt", data);
        assert!(!retry(&messages, "BLUE"));
        assert!(retry(&messages, "BLACK"));
        for path in [
            "./other/list.txt",
            "list.txt",
            "./data/list.txt.bak",
            "./Data/list.txt",
        ] {
            assert!(retry(&lookup(prompt, path, data), "BLUE"), "{path}");
        }
        for other in [
            "Read ./data/list.txt using read_file and explain the colour for 27.",
            "Read ./data/list.txt using read_file. Compare with my_flag. Return only the colour.",
            "Read ./data/list.txt using read_file. Reply with just the colour for 9.",
            "Read ./data/list.txt using read_file. Return only the common colour of 27 and 127.",
            "Read ./data/list.txt using read_file. Return only the colour for 027.",
        ] {
            assert!(
                retry(&lookup(other, "./data/list.txt", data), "BLUE"),
                "{other}"
            );
        }
        messages.push(Message::user(prompt));
        assert!(retry(&messages, "BLUE"));
        messages.pop();
        messages[2].tool_call_id = Some("other".into());
        assert!(retry(&messages, "BLUE"));
        messages[2].tool_call_id = Some("read1".into());
        messages[2].content = Some(json!({"error": "partial read", "result": data}).to_string());
        assert!(retry(&messages, "BLUE"));
    }
}
