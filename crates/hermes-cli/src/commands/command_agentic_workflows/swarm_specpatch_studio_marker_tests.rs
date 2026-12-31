// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::extract_marker_paths;

#[test]
fn extracts_path_and_file_markers_across_delimiters() {
    let text = concat!(
        "[step path=crates/hermes-cli/src/main.rs] ",
        "updated file=Cargo.toml, checked path=docs/guide.md; ",
        "and file=src/lib.rs\npath=, file=tail.txt"
    );
    assert_eq!(
        extract_marker_paths(text),
        vec![
            "crates/hermes-cli/src/main.rs".to_string(),
            "Cargo.toml".to_string(),
            "docs/guide.md".to_string(),
            "src/lib.rs".to_string(),
            "tail.txt".to_string(),
        ]
    );
}

#[test]
fn returns_empty_when_no_marker_paths_exist() {
    assert!(extract_marker_paths("").is_empty());
    assert!(extract_marker_paths("plain log line without markers").is_empty());
    assert!(extract_marker_paths("path= file=; path=]").is_empty());
}
