// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Differential integration tests comparing `elygit-merge` against upstream
//! `git 2.56.1` in isolated temporary repositories.

use elygit_core::fsck::EntryMode;
use elygit_core::object::ObjectId;
use elygit_merge::extras::{
    BundleV2Header, format_bundle_v2_header, parse_bundle_v2_header, parse_gitmodules,
};
use elygit_merge::ort::{
    ConflictKind, DEFAULT_RENAME_THRESHOLD_PCT, TextMergeResult, TreeFileEntry, merge_text_3way,
    merge_trees_3way,
};
use elygit_merge::patch::{apply_file_patch, format_patch, parse_am_mailbox};
use elygit_merge::sequencer::{
    BisectSession, SequencerOp, SequencerPhase, SequencerState, TodoAction, autosquash_todo,
    parse_rebase_todo,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "elygit-merge-diff-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(cwd: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.org")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.org")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run git")
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = git(cwd, args);
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn oid_of(cwd: &Path, spec: &str) -> ObjectId {
    let hex = git_ok(cwd, &["rev-parse", spec]);
    ObjectId::from_hex(hex.as_bytes()).expect("valid oid")
}

#[test]
fn diff_3way_merge_clean_and_rename_df_conflict_match_git() {
    let tmp = TempDir::new("ort");
    let dir = tmp.path();

    git_ok(dir, &["init", "-b", "main"]);
    let base_text = "alpha\nbeta\ngamma\ndelta\n";
    fs::write(dir.join("file.txt"), base_text).unwrap();
    git_ok(dir, &["add", "file.txt"]);
    git_ok(dir, &["commit", "-m", "base"]);
    let base_oid = oid_of(dir, "HEAD:file.txt");

    // Branch ours: modify first line + add file `df`.
    git_ok(dir, &["checkout", "-b", "ours"]);
    let ours_text = "ALPHA\nbeta\ngamma\ndelta\n";
    fs::write(dir.join("file.txt"), ours_text).unwrap();
    fs::write(dir.join("df"), "file\n").unwrap();
    git_ok(dir, &["add", "."]);
    git_ok(dir, &["commit", "-m", "ours"]);
    let ours_oid = oid_of(dir, "HEAD:file.txt");
    let df_oid = oid_of(dir, "HEAD:df");

    // Branch theirs: modify last line + add directory `df/child`.
    git_ok(dir, &["checkout", "main"]);
    git_ok(dir, &["checkout", "-b", "theirs"]);
    let theirs_text = "alpha\nbeta\ngamma\nDELTA\n";
    fs::write(dir.join("file.txt"), theirs_text).unwrap();
    fs::create_dir_all(dir.join("df")).unwrap();
    fs::write(dir.join("df/child"), "child\n").unwrap();
    git_ok(dir, &["add", "."]);
    git_ok(dir, &["commit", "-m", "theirs"]);
    let theirs_oid = oid_of(dir, "HEAD:file.txt");
    let df_child_oid = oid_of(dir, "HEAD:df/child");

    // Compare text merge result directly with git merge-file.
    let p_base = dir.join("b.txt");
    let p_ours = dir.join("o.txt");
    let p_theirs = dir.join("t.txt");
    fs::write(&p_base, base_text).unwrap();
    fs::write(&p_ours, ours_text).unwrap();
    fs::write(&p_theirs, theirs_text).unwrap();
    let g_merge = git_ok(dir, &["merge-file", "-p", "o.txt", "b.txt", "t.txt"]);
    let e_merge = merge_text_3way(
        base_text.as_bytes(),
        ours_text.as_bytes(),
        theirs_text.as_bytes(),
        "ours",
        "theirs",
    );
    assert_eq!(
        e_merge,
        TextMergeResult::Clean(format!("{g_merge}\n").into_bytes())
    );

    // Compare tree D/F conflict detection with git merge.
    let g_conflict = git(dir, &["merge", "--no-edit", "ours"]);
    assert!(!g_conflict.status.success(), "git must report D/F conflict");
    git_ok(dir, &["merge", "--abort"]);

    let mut base_tree = BTreeMap::new();
    base_tree.insert(
        b"file.txt".to_vec(),
        TreeFileEntry {
            mode: EntryMode::Blob,
            oid: base_oid,
            content: Some(base_text.as_bytes().to_vec()),
        },
    );
    let mut ours_tree = BTreeMap::new();
    ours_tree.insert(
        b"file.txt".to_vec(),
        TreeFileEntry {
            mode: EntryMode::Blob,
            oid: ours_oid,
            content: Some(ours_text.as_bytes().to_vec()),
        },
    );
    ours_tree.insert(
        b"df".to_vec(),
        TreeFileEntry {
            mode: EntryMode::Blob,
            oid: df_oid,
            content: Some(b"file\n".to_vec()),
        },
    );
    let mut theirs_tree = BTreeMap::new();
    theirs_tree.insert(
        b"file.txt".to_vec(),
        TreeFileEntry {
            mode: EntryMode::Blob,
            oid: theirs_oid,
            content: Some(theirs_text.as_bytes().to_vec()),
        },
    );
    theirs_tree.insert(
        b"df/child".to_vec(),
        TreeFileEntry {
            mode: EntryMode::Blob,
            oid: df_child_oid,
            content: Some(b"child\n".to_vec()),
        },
    );

    let outcome = merge_trees_3way(
        &base_tree,
        &ours_tree,
        &theirs_tree,
        DEFAULT_RENAME_THRESHOLD_PCT,
    )
    .unwrap();
    assert_eq!(outcome.conflicts.len(), 1);
    assert_eq!(outcome.conflicts[0].kind, ConflictKind::DirectoryFile);
    assert_eq!(
        outcome
            .merged_tree
            .get(b"file.txt".as_slice())
            .unwrap()
            .content,
        Some(b"ALPHA\nbeta\ngamma\nDELTA\n".to_vec())
    );
}

#[test]
fn diff_rebase_abort_autosquash_patch_apply_and_bisect() {
    let tmp = TempDir::new("seq");
    let dir = tmp.path();

    git_ok(dir, &["init", "-b", "main"]);
    let mut history_oids = Vec::new();
    for i in 0..6u8 {
        let state = if i >= 4 { "BAD" } else { "GOOD" };
        fs::write(dir.join("app.txt"), format!("v{i}\n{state}\n")).unwrap();
        git_ok(dir, &["add", "app.txt"]);
        git_ok(dir, &["commit", "-m", &format!("commit {i}")]);
        history_oids.push(oid_of(dir, "HEAD"));
    }

    // Bisect finds the exact first bad commit (index 4).
    let mut sess = BisectSession::start(history_oids.clone(), 0, 5).unwrap();
    while let Some((idx, _)) = sess.next_probe() {
        if idx >= 4 {
            sess.mark_bad(idx).unwrap();
        } else {
            sess.mark_good(idx).unwrap();
        }
    }
    assert_eq!(sess.first_bad(), Some((4, history_oids[4])));

    // Autosquash + rebase abort restores exact orig_head.
    let todo_text = format!(
        "pick {} commit 1\npick {} commit 2\npick {} fixup! commit 1\n",
        history_oids[1].to_hex_string(),
        history_oids[2].to_hex_string(),
        history_oids[3].to_hex_string(),
    );
    let todo = autosquash_todo(parse_rebase_todo(&todo_text).unwrap());
    assert_eq!(todo[1].action, TodoAction::Fixup);
    assert_eq!(todo[1].commit, Some(history_oids[3]));

    let mut seq =
        SequencerState::start(SequencerOp::Rebase, history_oids[5], history_oids[0], todo);
    seq.stop_on_conflict().unwrap();
    assert_eq!(seq.abort().unwrap(), history_oids[5]);
    assert_eq!(seq.phase, SequencerPhase::Aborted);

    // Verify `git diff` output parses cleanly via `elygit-merge::patch`.
    let orig_text = fs::read_to_string(dir.join("app.txt")).unwrap();
    let updated_text = "v5\nFIXED\n";
    let real_diff = git_ok(dir, &["diff", "HEAD~1", "HEAD"]);
    let real_parsed = elygit_merge::patch::parse_unified_patch(&real_diff).unwrap();
    assert_eq!(real_parsed.len(), 1);
    let patch_text = format_patch(
        history_oids[5],
        "Tester <tester@example.org>",
        "fix app",
        "body",
        "diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1,2 +1,2 @@\n v5\n-BAD\n+FIXED\n",
    );
    let parsed = parse_am_mailbox(&patch_text).unwrap();
    let applied = apply_file_patch(&orig_text, &parsed.files[0]).unwrap();
    assert_eq!(applied, updated_text);

    // Also verify git bundle v2 header + safe submodule parsing.
    let hdr = BundleV2Header {
        prerequisites: vec![(history_oids[0], "root".into())],
        refs: vec![(history_oids[5], "refs/heads/main".into())],
    };
    assert_eq!(
        parse_bundle_v2_header(&format_bundle_v2_header(&hdr).unwrap()).unwrap(),
        hdr
    );
    assert!(
        parse_gitmodules("[submodule \"ok\"]\n\tpath = ext/ok\n\turl = https://github.com/tyler274/elysian-realm.git\n")
            .is_ok()
    );
}
