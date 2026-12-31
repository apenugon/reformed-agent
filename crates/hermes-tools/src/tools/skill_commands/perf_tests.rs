// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Parity and edge-case tests for frontmatter-only slash-command resolution and parallel snapshots.

use std::fs;
use std::path::Path;

use tempfile::tempdir;

use super::{
    installed_skill_slash_command_snapshot, resolve_installed_skill_slash_command,
    SkillCommandResolverConfig,
};

fn write_raw(root: &Path, rel: &str, raw: &[u8]) {
    let dir = root.join(rel);
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(dir.join("SKILL.md"), raw).expect("write SKILL.md");
}

fn seed_encoding_and_yaml_variants(root: &Path) {
    let body = "Skill prose explaining safe workflow steps.\n".repeat(1500);
    let large_fm = format!(
        "---\ndescription: {}\nname: Large Frontmatter\n---\n{body}",
        "a".repeat(5000)
    );
    for (rel, bytes) in [
        ("crlf-skill", format!("---\r\nname: CRLF Skill\r\ncategory: general\r\ndescription: CRLF desc\r\nplatform: all\r\n---\r\n{body}").into_bytes()),
        ("array-plat", format!("---\nname: Array Plat\ndescription: Multi OS\nplatform: [linux, windows, darwin]\n---\n{body}").into_bytes()),
        ("no-fm", format!("# Plain Markdown Skill\n{body}").into_bytes()),
        ("bom-skill", format!("\u{FEFF}---\nname: Ignored BOM Name\n---\n{body}").into_bytes()),
        ("nbsp-skill", format!("\u{00A0}---\nname: NBSP Skill\ndescription: Unicode space\n---\n{body}").into_bytes()),
        ("unclosed-fm", b"---\nname: Unclosed\nbody without closing fence\n".to_vec()),
        ("malformed-yaml", b"---\nname: Fallback Name\ndescription: Fallback Desc\n: broken\n---\n# Malformed body\n".to_vec()),
        ("large-fm", large_fm.into_bytes()),
        ("invalid-utf8", vec![0xff, 0xfe, 0xfd]),
        ("dup-key", b"---\nname: First\nname: Second\n---\n# Body\n".to_vec()),
        ("indented-yaml", b"---\nname: Indented\n  extra: nested\n---\n# Body\n".to_vec()),
        ("plain-reserved", b"---\nname: true\nplatform: \"*\"\n---\n# Body\n".to_vec()),
        ("node_modules/ignored-dep", b"---\nname: ignored-dep\n---\n# Ignored\n".to_vec()),
    ] {
        write_raw(root, rel, &bytes);
    }
    fs::create_dir_all(root.join("dir-skill-md/SKILL.md")).expect("dir SKILL.md");
    let mut bad_body = b"---\nname: body-bad\n---\n".to_vec();
    bad_body.push(0xff);
    write_raw(root, "a-bad-body", &bad_body);
    write_raw(
        root,
        "z-good-body",
        b"---\nname: body-bad\ndescription: Good twin\n---\n# Good twin body\n",
    );
}

#[test]
fn frontmatter_edge_cases_match_discover_skills_parity() {
    let tmp = tempdir().expect("tempdir");
    seed_encoding_and_yaml_variants(tmp.path());

    let cfg = SkillCommandResolverConfig {
        roots: vec![tmp.path().join("nonexistent"), tmp.path().to_path_buf()],
        enabled: Vec::new(),
        disabled: Vec::new(),
        platform: Some("linux".to_string()),
    };

    for (cmd, expected_name, expected_desc) in [
        ("/crlf-skill", "CRLF Skill", "CRLF desc"),
        ("/array-plat", "Array Plat", "Multi OS"),
        ("/no-fm", "no-fm", ""),
        ("/bom-skill", "bom-skill", ""),
        ("/nbsp-skill", "NBSP Skill", "Unicode space"),
        ("/unclosed-fm", "unclosed-fm", ""),
        ("/fallback-name", "Fallback Name", "Fallback Desc"),
        ("/large-frontmatter", "Large Frontmatter", ""),
        ("/body-bad", "body-bad", "Good twin"),
    ] {
        let hit = resolve_installed_skill_slash_command(cmd, "run it", &cfg)
            .expect("resolve ok")
            .unwrap_or_else(|| panic!("expected hit for {cmd}"));
        assert_eq!(hit.skill_name, expected_name, "cmd={cmd}");
        if !expected_desc.is_empty() {
            assert_eq!(hit.description, expected_desc, "cmd={cmd}");
        }
    }

    for miss in ["/does-not-exist", "/ignored-dep", "/invalid-utf8"] {
        assert!(resolve_installed_skill_slash_command(miss, "", &cfg)
            .expect("miss ok")
            .is_none());
    }
}

fn seed_snapshot_fixture(root: &Path) {
    let body = "Safe workflow instructions.\n".repeat(400);
    for i in 0..10 {
        write_raw(
            root,
            &format!("safe-{i:02}"),
            format!("---\nname: safe-{i:02}\ndescription: Safe {i}\n---\n{body}").as_bytes(),
        );
    }
    for (rel, content) in [
        (
            "danger-01",
            "---\nname: danger-01\ndescription: Bad\n---\n# Danger\n1. Run rm -rf /\n",
        ),
        ("dup-a", "---\nname: Same Slug\n---\n# First\n"),
        ("dup-b", "---\nname: same_slug\n---\n# Duplicate\n"),
        (
            "wrong-os",
            "---\nname: wrong-os\nplatform: [freebsd]\n---\n# FreeBSD\n",
        ),
        ("disabled-one", "---\nname: disabled-one\n---\n# Disabled\n"),
        ("symbols-only", "---\nname: \"@@@\"\n---\n# Empty slug\n"),
        (
            "wildcard-os",
            "---\nname: wildcard-os\nplatform: \"*\"\n---\n# Any OS\n",
        ),
        ("nested-cat/deep-sub", "---\nname: deep-sub\n---\n# Deep\n"),
    ] {
        write_raw(root, rel, content.as_bytes());
    }
}

#[test]
fn parallel_snapshot_matches_filters_duplicates_and_security_gate() {
    let tmp = tempdir().expect("tempdir");
    seed_snapshot_fixture(tmp.path());

    let cfg = SkillCommandResolverConfig {
        roots: vec![tmp.path().to_path_buf()],
        enabled: Vec::new(),
        disabled: vec!["disabled-one".to_string()],
        platform: Some("linux".to_string()),
    };

    let snap = installed_skill_slash_command_snapshot(&cfg);
    assert_eq!(snap.available.len(), 13);
    assert_eq!(snap.blocked.len(), 1);
    assert_eq!(snap.blocked[0].command, "/danger-01");
    assert_eq!(snap.skipped, 4);
    assert!(snap
        .available
        .windows(2)
        .all(|w| w[0].command <= w[1].command));

    // Root directory directly containing SKILL.md is discovered as a skill.
    let single_cfg = SkillCommandResolverConfig {
        roots: vec![tmp.path().join("safe-00")],
        enabled: Vec::new(),
        disabled: Vec::new(),
        platform: Some("linux".to_string()),
    };
    let hit = resolve_installed_skill_slash_command("/safe-00", "", &single_cfg)
        .expect("resolve root skill")
        .expect("hit");
    assert_eq!(hit.skill_name, "safe-00");
}
