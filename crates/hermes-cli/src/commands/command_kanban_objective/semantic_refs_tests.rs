// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use super::extract_semantic_refs_for_file;

#[test]
fn extracts_js_and_ts_imports_and_requires_in_order() {
    let source = concat!(
        "import { alpha } from './alpha';\n",
        "import beta from \"  ../beta/mod  \";\n",
        "const fs = require( 'node:fs' );\n",
        "const path = require(\"path\");\n",
    );
    let expected = vec![
        "./alpha".to_string(),
        "../beta/mod".to_string(),
        "node:fs".to_string(),
        "path".to_string(),
    ];
    for ext in ["ts", "tsx", "js", "jsx"] {
        assert_eq!(extract_semantic_refs_for_file(ext, source), expected);
    }
}

#[test]
fn returns_empty_for_js_without_imports_and_preserves_other_languages() {
    assert!(extract_semantic_refs_for_file("ts", "export const x = 1;\n").is_empty());
    assert_eq!(
        extract_semantic_refs_for_file("rs", "use std::fmt;\nmod helper;\n"),
        vec!["std::fmt".to_string(), "helper".to_string()]
    );
    assert_eq!(
        extract_semantic_refs_for_file("py", "import os, sys\nfrom pathlib import Path\n"),
        vec!["os".to_string(), "sys".to_string(), "pathlib".to_string()]
    );
    assert!(extract_semantic_refs_for_file("md", "from './ignored'").is_empty());
}
