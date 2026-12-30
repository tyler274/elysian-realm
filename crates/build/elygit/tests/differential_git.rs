// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Differential integration tests comparing `elygit` against upstream `git`
//! in isolated temporary repositories.

use ssh_key::LineEnding;
use ssh_key::PrivateKey;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("elygit-diff-{label}-{}-{id}", std::process::id()));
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

fn elygit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_elygit")
}

fn run(prog: &str, cwd: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(prog);
    cmd.current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn command");
    if let Some(bytes) = stdin_bytes {
        child
            .stdin
            .take()
            .expect("stdin pipe")
            .write_all(bytes)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait for command")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn diff_elygit_created_repo_matches_git_and_passes_strict_fsck() {
    let tmp = TempDir::new("create");
    let dir = tmp.path();

    let init = run(elygit_bin(), dir, &["init", "-b", "main"], None);
    assert!(init.status.success(), "{:?}", init);

    assert!(
        run(elygit_bin(), dir, &["config", "user.name", "Alice"], None)
            .status
            .success()
    );
    assert!(
        run(
            elygit_bin(),
            dir,
            &["config", "user.email", "alice@example.org"],
            None
        )
        .status
        .success()
    );

    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("hello.txt"), b"hello zero-c world\n").unwrap();
    fs::write(dir.join("sub/nested.txt"), b"nested payload\n").unwrap();

    // hash-object matches upstream git verbatim.
    let e_hash = run(elygit_bin(), dir, &["hash-object", "-w", "hello.txt"], None);
    let g_hash = run("git", dir, &["hash-object", "hello.txt"], None);
    assert_eq!(e_hash.status.code(), Some(0));
    assert_eq!(g_hash.status.code(), Some(0));
    assert_eq!(stdout_str(&e_hash), stdout_str(&g_hash));
    let blob_oid = stdout_str(&e_hash).trim().to_owned();

    // cat-file -t / -s / -p / -e match upstream git.
    for flag in ["-t", "-s", "-p", "-e"] {
        let e = run(elygit_bin(), dir, &["cat-file", flag, &blob_oid], None);
        let g = run("git", dir, &["cat-file", flag, &blob_oid], None);
        assert_eq!(e.status.code(), g.status.code(), "flag={flag}");
        assert_eq!(e.stdout, g.stdout, "flag={flag}");
    }

    // mktree matches upstream git verbatim.
    let mktree_in = format!("100644 blob {blob_oid}\thello.txt\n");
    let e_tree = run(elygit_bin(), dir, &["mktree"], Some(mktree_in.as_bytes()));
    let g_tree = run("git", dir, &["mktree"], Some(mktree_in.as_bytes()));
    assert_eq!(e_tree.status.code(), Some(0));
    assert_eq!(g_tree.status.code(), Some(0));
    assert_eq!(stdout_str(&e_tree), stdout_str(&g_tree));

    // add + write-tree + commit -s + git fsck --strict.
    assert!(run(elygit_bin(), dir, &["add", "."], None).status.success());
    let wt = run(elygit_bin(), dir, &["write-tree"], None);
    assert_eq!(wt.status.code(), Some(0));
    let root_tree = stdout_str(&wt).trim().to_owned();

    let commit = run(
        elygit_bin(),
        dir,
        &["commit", "-s", "-m", "initial commit"],
        None,
    );
    assert_eq!(
        commit.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&commit.stderr)
    );

    // Upstream git must agree on tree listing, HEAD, and pass strict fsck!
    let e_ls = run(elygit_bin(), dir, &["ls-tree", "-r", "HEAD"], None);
    let g_ls = run("git", dir, &["ls-tree", "-r", "HEAD"], None);
    assert_eq!(e_ls.status.code(), Some(0));
    assert_eq!(g_ls.status.code(), Some(0));
    assert_eq!(stdout_str(&e_ls), stdout_str(&g_ls));
    assert_eq!(
        stdout_str(&run("git", dir, &["rev-parse", "HEAD^{tree}"], None)).trim(),
        root_tree
    );

    let fsck = run("git", dir, &["fsck", "--strict", "--full"], None);
    assert_eq!(
        fsck.status.code(),
        Some(0),
        "git fsck failed: {}",
        String::from_utf8_lossy(&fsck.stderr)
    );

    let msg = stdout_str(&run("git", dir, &["log", "-1", "--format=%B"], None));
    assert!(msg.contains("Signed-off-by: Alice <alice@example.org>"));

    // Clean worktree status agrees.
    let e_st = run(elygit_bin(), dir, &["status", "--short"], None);
    let g_st = run("git", dir, &["status", "--short"], None);
    assert_eq!(e_st.status.code(), Some(0));
    assert_eq!(stdout_str(&e_st), stdout_str(&g_st));

    // Unconfigured/missing ref checks match upstream git exit codes verbatim.
    let e_verify_miss = run(
        elygit_bin(),
        dir,
        &["show-ref", "--verify", "refs/heads/nope"],
        None,
    );
    let g_verify_miss = run(
        "git",
        dir,
        &["show-ref", "--verify", "refs/heads/nope"],
        None,
    );
    assert_eq!(e_verify_miss.status.code(), Some(128));
    assert_eq!(e_verify_miss.status.code(), g_verify_miss.status.code());

    let e_miss = run(elygit_bin(), dir, &["show-ref", "refs/heads/nope"], None);
    let g_miss = run("git", dir, &["show-ref", "refs/heads/nope"], None);
    assert_eq!(e_miss.status.code(), Some(1));
    assert_eq!(e_miss.status.code(), g_miss.status.code());
}

#[test]
fn diff_elygit_reads_upstream_git_dynamic_huffman_objects() {
    let tmp = TempDir::new("read-git");
    let dir = tmp.path();

    assert!(
        run("git", dir, &["init", "-b", "main"], None)
            .status
            .success()
    );
    assert!(
        run("git", dir, &["config", "user.name", "Bob"], None)
            .status
            .success()
    );
    assert!(
        run(
            "git",
            dir,
            &["config", "user.email", "bob@example.org"],
            None
        )
        .status
        .success()
    );

    // Large repetitive payload triggers RFC 1951 dynamic Huffman DEFLATE in upstream git.
    let content = "elygit-huffman-line-0123456789abcdef\n".repeat(600);
    fs::write(dir.join("data.txt"), content.as_bytes()).unwrap();
    fs::write(dir.join("small.txt"), b"tiny\n").unwrap();
    assert!(run("git", dir, &["add", "."], None).status.success());
    assert!(
        run("git", dir, &["commit", "-m", "from upstream git"], None)
            .status
            .success()
    );

    let g_head = stdout_str(&run("git", dir, &["rev-parse", "HEAD"], None));
    let e_head = stdout_str(&run(elygit_bin(), dir, &["rev-parse", "HEAD"], None));
    assert_eq!(e_head, g_head);

    let g_refs = stdout_str(&run("git", dir, &["show-ref", "--heads"], None));
    let e_refs = stdout_str(&run(elygit_bin(), dir, &["show-ref", "--heads"], None));
    assert_eq!(e_refs, g_refs);

    let g_data_oid = stdout_str(&run("git", dir, &["rev-parse", "HEAD:data.txt"], None));
    let data_oid = g_data_oid.trim();
    // Verify elygit reads the Huffman-compressed blob verbatim.
    let e_cat = run(elygit_bin(), dir, &["cat-file", "-p", data_oid], None);
    assert_eq!(e_cat.status.code(), Some(0));
    assert_eq!(e_cat.stdout, content.as_bytes());

    let e_ls = run(elygit_bin(), dir, &["ls-tree", "-r", "HEAD"], None);
    let g_ls = run("git", dir, &["ls-tree", "-r", "HEAD"], None);
    assert_eq!(stdout_str(&e_ls), stdout_str(&g_ls));

    let e_log = run(elygit_bin(), dir, &["log", "--oneline", "-n", "1"], None);
    assert_eq!(e_log.status.code(), Some(0));
    assert_eq!(
        stdout_str(&e_log).trim(),
        format!("{} from upstream git", &g_head.trim()[..7])
    );

    // Confirm index modification detection in status.
    fs::write(dir.join("small.txt"), b"modified\n").unwrap();
    fs::write(dir.join("untracked.txt"), b"new\n").unwrap();
    let e_st = stdout_str(&run(elygit_bin(), dir, &["status", "--short"], None));
    assert!(e_st.contains(" M small.txt"), "got: {e_st}");
    assert!(e_st.contains("?? untracked.txt"), "got: {e_st}");
}

#[test]
fn diff_sha256_hash_object_and_ed25519_ssh_signing() {
    let tmp = TempDir::new("sha256-sign");
    let dir = tmp.path();

    assert!(
        run(
            elygit_bin(),
            dir,
            &["init", "--object-format=sha256", "-b", "main"],
            None
        )
        .status
        .success()
    );
    assert!(
        run(elygit_bin(), dir, &["config", "user.name", "Carol"], None)
            .status
            .success()
    );
    assert!(
        run(
            elygit_bin(),
            dir,
            &["config", "user.email", "carol@example.org"],
            None
        )
        .status
        .success()
    );

    fs::write(dir.join("note.txt"), b"sha256 verified\n").unwrap();
    let e_hash = run(elygit_bin(), dir, &["hash-object", "-w", "note.txt"], None);
    let g_hash = run("git", dir, &["hash-object", "note.txt"], None);
    assert_eq!(stdout_str(&e_hash).trim().len(), 64);
    assert_eq!(stdout_str(&e_hash), stdout_str(&g_hash));

    // Generate ephemeral test-only ED25519 key in temp dir (never committed).
    let privkey = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[9u8; 32])),
        "test",
    )
    .expect("build test key");
    let other_pub = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[3u8; 32])),
        "other",
    )
    .expect("build other key")
    .public_key()
    .to_openssh()
    .expect("encode other pub");

    let priv_path = dir.join("test_ed25519");
    let pub_path = dir.join("test_ed25519.pub");
    let other_pub_path = dir.join("other.pub");
    fs::write(
        &priv_path,
        privkey.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(
        &pub_path,
        privkey.public_key().to_openssh().unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(&other_pub_path, other_pub.as_bytes()).unwrap();

    assert!(
        run(elygit_bin(), dir, &["add", "note.txt"], None)
            .status
            .success()
    );
    let commit = run(
        elygit_bin(),
        dir,
        &[
            "commit",
            "-s",
            "-S",
            "--signing-key",
            "test_ed25519",
            "-m",
            "signed sha256 commit",
        ],
        None,
    );
    assert_eq!(
        commit.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&commit.stderr)
    );

    let ok_verify = run(
        elygit_bin(),
        dir,
        &["commit", "--verify-sig", "test_ed25519.pub"],
        None,
    );
    assert_eq!(ok_verify.status.code(), Some(0));
    assert!(stdout_str(&ok_verify).contains("Good \"git\" signature (SHA256:"));

    let bad_verify = run(
        elygit_bin(),
        dir,
        &["commit", "--verify-sig", "other.pub"],
        None,
    );
    assert_eq!(bad_verify.status.code(), Some(1));

    // Upstream git fsck validates the signed SHA-256 commit object cleanly.
    let fsck = run("git", dir, &["fsck", "--strict", "--full"], None);
    assert_eq!(
        fsck.status.code(),
        Some(0),
        "git fsck failed: {}",
        String::from_utf8_lossy(&fsck.stderr)
    );

    // Unknown subcommand returns canonical Git usage exit code 129.
    let bad_cmd = run(elygit_bin(), dir, &["nonexistent-cmd"], None);
    assert_eq!(bad_cmd.status.code(), Some(129));
}
