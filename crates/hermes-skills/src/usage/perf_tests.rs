// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Regression and edge-case tests for hoisted usage provenance and frontmatter name reads.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tempfile::tempdir;

use super::{
    agent_created_report, list_agent_created_skill_names, read_skill_name_from_file, save_usage,
    SkillUsageRecord, STATE_ACTIVE,
};
use crate::store::MAX_SKILL_META_BYTES;

fn write_raw_skill(dir: &Path, raw: &[u8]) {
    fs::create_dir_all(dir).expect("create skill dir");
    fs::write(dir.join("SKILL.md"), raw).expect("write SKILL.md");
}

fn assert_case(tmp: &Path, slug: &str, raw: &[u8], expected: &str) {
    let dir = tmp.join(slug);
    write_raw_skill(&dir, raw);
    assert_eq!(
        read_skill_name_from_file(&dir.join("SKILL.md"), slug),
        expected,
        "case={slug}"
    );
}

#[test]
fn frontmatter_name_reader_handles_encodings_and_large_bodies() {
    let tmp = tempdir().expect("tempdir");
    let body = "Body line explaining skill workflow.\n".repeat(1600);
    let large_fm = format!(
        "---\ndescription: {}\nname: deep-fm\n---\n{body}",
        "a".repeat(5000)
    );

    assert_case(tmp.path(), "empty", b"", "empty");
    assert_case(
        tmp.path(),
        "crlf",
        format!("---\r\nname: crlf-skill\r\n---\r\n{body}").as_bytes(),
        "crlf-skill",
    );
    assert_case(
        tmp.path(),
        "bom",
        format!("\u{FEFF}---\nname: bom-skill\n---\n{body}").as_bytes(),
        "bom",
    );
    assert_case(
        tmp.path(),
        "nbsp",
        format!("\u{00A0}---\nname: nbsp-skill\n---\n{body}").as_bytes(),
        "nbsp-skill",
    );
    assert_case(
        tmp.path(),
        "quoted",
        format!("---\nname: \"quoted-skill\"\n---\n{body}").as_bytes(),
        "quoted-skill",
    );
    assert_case(tmp.path(), "large_fm", large_fm.as_bytes(), "deep-fm");
    assert_case(
        tmp.path(),
        "dash_body",
        b"-- not frontmatter\nbody\n",
        "dash_body",
    );

    let mut oversized = b"---\nname: too-big\n---\n".to_vec();
    oversized.resize(MAX_SKILL_META_BYTES + 1, b'x');
    assert_case(tmp.path(), "oversized", &oversized, "oversized");
}

const YAML_SCALAR_CASES: &[(&str, &str, &str)] = &[
    ("numeric", "---\nname: 123\n---\nbody\n", "numeric"),
    ("bool_val", "---\nname: true\n---\nbody\n", "bool_val"),
    (
        "no_name",
        "---\ncategory: ops\ndescription: Plain\n---\nbody\n",
        "no_name",
    ),
    (
        "dup_key",
        "---\nname: first\nname: second\n---\nbody\n",
        "second",
    ),
    (
        "indent",
        "---\nname: top\n  nested: value\n---\nbody\n",
        "indent",
    ),
    (
        "bad_after",
        "---\nname: valid\nbroken: [\n---\nbody\n",
        "bad_after",
    ),
    ("no_colon", "---\nnotyaml\n---\nbody\n", "no_colon"),
    (
        "colon_val",
        "---\nname: sha256:0123456789abcdef\n---\nbody\n",
        "sha256:0123456789abcdef",
    ),
    (
        "trailing_colon",
        "---\nname: trail:\n---\nbody\n",
        "trailing_colon",
    ),
    ("bad_key", "---\n1bad: val\nname: ok\n---\nbody\n", "ok"),
    ("bad_squote", "---\nname: 'a''b'\n---\nbody\n", "a'b"),
    (
        "blank_line",
        "---\n   \nname: spaced-yaml\n---\nbody\n",
        "spaced-yaml",
    ),
];

#[test]
fn frontmatter_name_reader_handles_yaml_scalar_and_fallback_cases() {
    let tmp = tempdir().expect("tempdir");
    for &(slug, raw, expected) in YAML_SCALAR_CASES {
        assert_case(tmp.path(), slug, raw.as_bytes(), expected);
    }
}

fn usage_rec(
    agent_created: bool,
    pinned: bool,
    used: Option<&str>,
    viewed: Option<&str>,
    patched: Option<&str>,
) -> SkillUsageRecord {
    SkillUsageRecord {
        use_count: u64::from(used.is_some()),
        view_count: u64::from(viewed.is_some()) * 2,
        patch_count: u64::from(patched.is_some()) * 3,
        state: STATE_ACTIVE.to_string(),
        pinned,
        archived_at: None,
        last_used_at: used.map(str::to_string),
        last_viewed_at: viewed.map(str::to_string),
        last_patched_at: patched.map(str::to_string),
        agent_created,
    }
}

fn seed_mixed_provenance(skills: &Path) {
    fs::create_dir_all(skills.join(".hub")).expect("create .hub");
    let hub_body = "Hub documentation.\n".repeat(1600);
    write_raw_skill(
        &skills.join("cat/hub-dir"),
        format!("---\nname: hub-declared\n---\n{hub_body}").as_bytes(),
    );
    fs::write(skills.join(".bundled_manifest"), "bundled-one:abc\n").expect("bundled");
    fs::write(
        skills.join(".hub/lock.json"),
        r#"{"installed":[{"name":"hub-lock","install_path":"cat/hub-dir"},{"name":"no-path"}]}"#,
    )
    .expect("lock");
    let mut usage = BTreeMap::new();
    let t1 = Some("2026-01-01T00:00:00Z");
    usage.insert("bundled-one".into(), usage_rec(true, false, t1, None, None));
    usage.insert(
        "hub-declared".into(),
        usage_rec(true, false, t1, None, None),
    );
    usage.insert("hub-lock".into(), usage_rec(true, false, None, None, None));
    usage.insert(" ".into(), usage_rec(true, false, None, None, None));
    usage.insert(
        "manual-only".into(),
        usage_rec(false, false, None, None, None),
    );
    usage.insert(
        "zeta-agent".into(),
        usage_rec(
            true,
            false,
            Some("2026-02-01T00:00:00Z"),
            Some("2026-03-01T00:00:00Z"),
            Some("2026-01-15T00:00:00Z"),
        ),
    );
    usage.insert(
        "alpha-agent".into(),
        usage_rec(true, true, None, None, Some("2026-04-01T00:00:00Z")),
    );
    save_usage(skills, &usage).expect("save usage");
}

#[test]
fn agent_created_queries_hoist_protection_and_preserve_report_fields() {
    let tmp = tempdir().expect("tempdir");
    let skills = tmp.path();
    assert!(list_agent_created_skill_names(skills).is_empty());
    assert!(agent_created_report(skills).is_empty());

    seed_mixed_provenance(skills);

    assert_eq!(
        list_agent_created_skill_names(skills),
        vec!["alpha-agent", "zeta-agent"]
    );
    let report = agent_created_report(skills);
    assert_eq!(report.len(), 2);
    assert_eq!(report[0].name, "alpha-agent");
    assert!(report[0].pinned);
    assert_eq!(report[0].activity_count, 3);
    assert_eq!(
        report[0].last_activity_at.as_deref(),
        Some("2026-04-01T00:00:00Z")
    );
    assert_eq!(report[1].name, "zeta-agent");
    assert_eq!(report[1].activity_count, 6);
    assert_eq!(
        report[1].last_activity_at.as_deref(),
        Some("2026-03-01T00:00:00Z")
    );

    fs::write(
        skills.join(".bundled_manifest"),
        " ".repeat(MAX_SKILL_META_BYTES + 1),
    )
    .expect("oversized manifest");
    assert!(list_agent_created_skill_names(skills).is_empty());
    assert!(agent_created_report(skills).is_empty());
}

#[test]
fn hub_installed_names_fast_path_and_parallel_frontmatter_reads() {
    let tmp = tempdir().expect("tempdir");
    let skills = tmp.path();
    fs::create_dir_all(skills.join(".hub")).expect("mkdir .hub");
    let mut entries = Vec::new();
    let mut usage = BTreeMap::new();
    for i in 0..10 {
        let dir_name = format!("hub-entry-{i:02}");
        let declared = format!("hub-declared-{i:02}");
        write_raw_skill(
            &skills.join("cat_hub").join(&dir_name),
            format!("---\nname: {declared}\n---\n# body\n").as_bytes(),
        );
        entries.push(serde_json::json!({
            "name": dir_name,
            "install_path": format!("cat_hub/{dir_name}")
        }));
        usage.insert(declared, usage_rec(true, false, None, None, None));
    }
    entries.push(serde_json::json!({"name": "missing-hub", "install_path": "cat_hub/missing-dir"}));
    entries.push(serde_json::json!({"name": "comp-hub", "install_path": "cat_hub/comp-skill"}));
    usage.insert(
        "agent-survivor".into(),
        usage_rec(true, false, None, None, None),
    );
    fs::write(
        skills.join(".hub/lock.json"),
        serde_json::json!({"installed": entries}).to_string(),
    )
    .expect("write lock");
    save_usage(skills, &usage).expect("save usage");

    assert_eq!(
        list_agent_created_skill_names(skills),
        vec!["agent-survivor"]
    );
}
