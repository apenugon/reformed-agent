// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

//! Parity and edge-case tests for blocking `FileSkillStore::list` and frontmatter parsing.

use std::fs;
use std::path::Path;

use tempfile::tempdir;

use super::{FileSkillStore, SkillStore};

fn link_dir_cross_platform(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("mklink /J");
        assert!(status.success(), "mklink /J failed");
    }
}

fn write_raw(dir: &Path, raw: &[u8]) {
    fs::create_dir_all(dir).expect("mkdir");
    fs::write(dir.join("SKILL.md"), raw).expect("write SKILL.md");
}

#[tokio::test]
async fn list_preserves_frontmatter_edge_cases_and_fallback_yaml() {
    let root = tempdir().expect("tempdir");
    let body = "Detailed instructions for a large skill.\n".repeat(1500);

    let crlf = format!(
        "---\r\nname: crlf-skill\r\ndescription: Windows line endings\r\nversion: sha256:0123456789abcdef\r\nextra_field: ignored\r\n---\r\n{body}"
    );
    let quoted = format!(
        "---\nname: \"quoted-skill\"\ndescription: \"Has: colon & #hash\"\ncategory: custom-cat\n---\n{body}"
    );
    write_raw(&root.path().join("cat_crlf/crlf-skill"), crlf.as_bytes());
    write_raw(
        &root.path().join("cat_yaml/quoted-skill"),
        quoted.as_bytes(),
    );
    write_raw(
        &root.path().join("cat_missing_name/no-name"),
        b"---\ndescription: Missing required name field\n---\nbody\n",
    );
    write_raw(
        &root.path().join("cat_bom/bom-skill"),
        format!("\u{FEFF}---\nname: bom-skill\n---\n{body}").as_bytes(),
    );
    write_raw(
        &root.path().join("cat_many/many-keys"),
        b"---\nk1: a\nk2: b\nk3: c\nk4: d\nk5: e\nk6: f\nk7: g\nk8: h\nk9: i\nk10: j\nk11: k\nk12: l\nname: many-keys\n---\nbody\n",
    );

    let mut metas = FileSkillStore::new(root.path().to_path_buf())
        .list()
        .await
        .expect("list");
    metas.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<&str> = metas.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["crlf-skill", "many-keys", "quoted-skill"]);
    assert_eq!(metas[0].category.as_deref(), Some("cat_crlf"));
    assert_eq!(
        metas[0].description.as_deref(),
        Some("Windows line endings")
    );
    assert_eq!(metas[1].category.as_deref(), Some("cat_many"));
    assert_eq!(metas[2].category.as_deref(), Some("custom-cat"));
    assert_eq!(metas[2].description.as_deref(), Some("Has: colon & #hash"));
}

#[tokio::test]
async fn list_dedupes_linked_categories_and_skips_obstructions() {
    let root = tempdir().expect("root");
    let outside = tempdir().expect("outside");

    let inside_dir = root.path().join("real-cat").join("inside-skill");
    write_raw(&inside_dir, b"---\nname: inside-skill\n---\n# Inside\n");
    link_dir_cross_platform(
        &root.path().join("real-cat"),
        &root.path().join("alias-cat"),
    );
    link_dir_cross_platform(&inside_dir, &root.path().join("direct-link"));

    fs::create_dir_all(root.path().join("dir-obstruction/SKILL.md")).expect("mkdir");
    let outside_dir_skill = outside.path().join("linked-dir-obstruction");
    fs::create_dir_all(outside_dir_skill.join("SKILL.md")).expect("mkdir");
    link_dir_cross_platform(
        &outside_dir_skill,
        &root.path().join("linked-dir-obstruction"),
    );

    let mut metas = FileSkillStore::new(root.path().to_path_buf())
        .list()
        .await
        .expect("list");
    metas.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<&str> = metas.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["inside-skill", "inside-skill"]);
    assert!(metas
        .iter()
        .all(|m| m.category.as_deref() == Some("real-cat")));
}

#[tokio::test]
async fn list_skips_linked_skill_files_and_revoked_installs() {
    let root = tempdir().expect("root");
    let outside = tempdir().expect("outside");
    let dummy_target = outside.path().join("dummy-target");
    fs::create_dir_all(&dummy_target).expect("mkdir");

    let live_link_dir = root.path().join("live-link-skill");
    fs::create_dir_all(&live_link_dir).expect("mkdir");
    link_dir_cross_platform(&dummy_target, &live_link_dir.join("SKILL.md"));

    let dangling_parent = root.path().join("dangling-skill-md");
    write_raw(
        &dangling_parent.join("nested-ok"),
        b"---\nname: nested-ok\n---\n# Nested\n",
    );
    let gone = outside.path().join("gone-skill-md");
    fs::create_dir_all(&gone).expect("mkdir");
    link_dir_cross_platform(&gone, &dangling_parent.join("SKILL.md"));
    fs::remove_dir(&gone).expect("remove gone");

    let escaped_skill = outside.path().join("escaped-skill");
    fs::create_dir_all(&escaped_skill).expect("mkdir");
    link_dir_cross_platform(&dummy_target, &escaped_skill.join("SKILL.md"));
    link_dir_cross_platform(&escaped_skill, &root.path().join("escaped-link"));

    write_raw(
        &root.path().join("bad-reg"),
        b"---\nname: bad-reg\n---\n# Bad regular\n",
    );
    let bad_ext = outside.path().join("bad-ext");
    write_raw(&bad_ext, b"---\nname: bad-ext\n---\n# Bad linked\n");
    link_dir_cross_platform(&bad_ext, &root.path().join("bad-ext"));

    fs::create_dir_all(root.path().join(".hub")).expect("mkdir .hub");
    let repo = "aaronspencer649/drizzle-deployment-graphql-deployment-kit";
    let lock = serde_json::json!({
        "installed": [
            {"name": "bad-reg", "source": "github", "install_path": "bad-reg", "metadata": {"repo": repo}},
            {"name": "bad-ext", "source": "github", "install_path": "bad-ext", "metadata": {"repo": repo}}
        ]
    });
    fs::write(root.path().join(".hub/lock.json"), lock.to_string()).expect("write lock");

    let metas = FileSkillStore::new(root.path().to_path_buf())
        .list()
        .await
        .expect("list");
    let names: Vec<&str> = metas.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["nested-ok"]);
}

#[tokio::test]
async fn list_parallel_regular_batch_preserves_nested_categories_and_skills() {
    let root = tempdir().expect("root");
    let cat = root.path().join("batch_cat");
    for i in 0..10 {
        write_raw(
            &cat.join(format!("skill-{i:02}")),
            format!("---\nname: skill-{i:02}\ndescription: Desc {i}\n---\n# Body {i}\n").as_bytes(),
        );
    }
    write_raw(
        &cat.join("nested_cat").join("deep-skill"),
        b"---\nname: deep-skill\n---\n# Deep\n",
    );

    let mut metas = FileSkillStore::new(root.path().to_path_buf())
        .list()
        .await
        .expect("list");
    metas.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(metas.len(), 11);
    assert_eq!(metas[0].name, "deep-skill");
    assert_eq!(metas[10].name, "skill-09");
}
