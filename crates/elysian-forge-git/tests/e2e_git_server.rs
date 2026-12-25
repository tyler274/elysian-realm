//! End-to-end localhost Smart HTTP Git server integration tests (`DAB-1014`).
//!
//! Exercises real `git clone` and `git push` against an ephemeral `axum` server
//! backed by a temporary bare repository and a freshly generated ED25519 SSH
//! keypair (never committed to disk outside the test tempdir).

#![cfg(all(feature = "transport-http", not(miri)))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use elysian_forge_git::smart_http::{ForgeGitState, build_router};
use elysian_forge_git::snapshot::{SnapshotMode, SnapshotOutcome};
use ssh_key::PublicKey;
use tokio::net::TcpListener;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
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

fn run_git(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn git")
}

fn run_git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = run_git(cwd, args);
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn configure_repo_identity(repo: &Path, key_path: Option<&Path>) {
    run_git_ok(repo, &["config", "user.name", "Forge Tester"]);
    run_git_ok(repo, &["config", "user.email", "tester@example.org"]);
    if let Some(key) = key_path {
        run_git_ok(repo, &["config", "gpg.format", "ssh"]);
        run_git_ok(repo, &["config", "gpg.ssh.program", "ssh-keygen"]);
        run_git_ok(repo, &["config", "user.signingkey", &key.to_string_lossy()]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn localhost_smart_http_clone_and_pre_receive_gates() {
    let root = TempDir::new("elysian-forge-git-e2e");
    let repos_root = root.path().join("repos");
    fs::create_dir_all(&repos_root).expect("create repos root");

    // Generate an ephemeral ED25519 SSH keypair strictly inside tempdir.
    let key_path = root.path().join("id_ed25519");
    let keygen = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C", "tester@example.org", "-f"])
        .arg(&key_path)
        .output()
        .expect("spawn ssh-keygen");
    assert!(
        keygen.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let pub_key_str = fs::read_to_string(root.path().join("id_ed25519.pub")).expect("read pubkey");
    let pub_key = PublicKey::from_openssh(pub_key_str.trim()).expect("parse ed25519 pubkey");

    // Seed bare repo demo.git with one signed initial commit on refs/heads/main.
    let bare_repo = repos_root.join("demo.git");
    run_git_ok(
        root.path(),
        &["init", "--bare", "-b", "main", &bare_repo.to_string_lossy()],
    );
    let seed = root.path().join("seed");
    fs::create_dir_all(&seed).expect("create seed dir");
    run_git_ok(&seed, &["init", "-b", "main"]);
    configure_repo_identity(&seed, Some(&key_path));
    fs::write(seed.join("README.md"), "hello forge\n").expect("write seed file");
    run_git_ok(&seed, &["add", "README.md"]);
    run_git_ok(&seed, &["commit", "-S", "-s", "-m", "init: seed repo"]);
    run_git_ok(
        &seed,
        &[
            "push",
            &bare_repo.to_string_lossy(),
            "refs/heads/main:refs/heads/main",
        ],
    );
    let initial_oid = run_git_ok(&bare_repo, &["rev-parse", "refs/heads/main"]);

    // Start localhost Smart HTTP server.
    let state = Arc::new(ForgeGitState::new(
        repos_root.clone(),
        vec![pub_key],
        true,
        SnapshotMode::FallbackNoOp,
    ));
    let app = build_router(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind localhost");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let url = format!("http://{addr}/demo.git");

    // 1. Real `git clone` succeeds.
    let work = root.path().join("work");
    run_git_ok(root.path(), &["clone", &url, &work.to_string_lossy()]);
    assert_eq!(
        fs::read_to_string(work.join("README.md")).expect("read cloned file"),
        "hello forge\n"
    );

    // 2. Unsigned commit push MUST be rejected and leave remote main unchanged.
    configure_repo_identity(&work, Some(&key_path));
    fs::write(work.join("unsigned.txt"), "nope\n").expect("write unsigned");
    run_git_ok(&work, &["add", "unsigned.txt"]);
    run_git_ok(
        &work,
        &["commit", "--no-gpg-sign", "-s", "-m", "unsigned commit"],
    );
    let unsigned_push = run_git(&work, &["push", "origin", "main"]);
    assert!(!unsigned_push.status.success(), "unsigned push must fail");
    let stderr = String::from_utf8_lossy(&unsigned_push.stderr);
    assert!(
        stderr.contains("unsigned commit rejected"),
        "unexpected stderr: {stderr}"
    );
    assert_eq!(
        run_git_ok(&bare_repo, &["rev-parse", "refs/heads/main"]),
        initial_oid
    );

    // 3. Signed-but-missing-DCO commit push MUST be rejected.
    run_git_ok(&work, &["reset", "--hard", "HEAD~1"]);
    fs::write(work.join("nodco.txt"), "nope\n").expect("write nodco");
    run_git_ok(&work, &["add", "nodco.txt"]);
    run_git_ok(&work, &["commit", "-S", "-m", "signed without trailer"]);
    let nodco_push = run_git(&work, &["push", "origin", "main"]);
    assert!(!nodco_push.status.success(), "missing-DCO push must fail");
    let stderr = String::from_utf8_lossy(&nodco_push.stderr);
    assert!(
        stderr.contains("missing DCO 1.1 Signed-off-by"),
        "unexpected stderr: {stderr}"
    );
    assert_eq!(
        run_git_ok(&bare_repo, &["rev-parse", "refs/heads/main"]),
        initial_oid
    );

    // 4. Signed + DCO fast-forward push MUST succeed and trigger snapshot hook.
    run_git_ok(&work, &["reset", "--hard", "HEAD~1"]);
    fs::write(work.join("signed.txt"), "ok\n").expect("write signed");
    run_git_ok(&work, &["add", "signed.txt"]);
    run_git_ok(&work, &["commit", "-S", "-s", "-m", "feat: signed and dco"]);
    let signed_oid = run_git_ok(&work, &["rev-parse", "HEAD"]);
    run_git_ok(&work, &["push", "origin", "main"]);
    assert_eq!(
        run_git_ok(&bare_repo, &["rev-parse", "refs/heads/main"]),
        signed_oid
    );
    {
        let snaps = state.snapshots.lock().expect("lock snapshots");
        assert_eq!(snaps.len(), 1);
        assert!(matches!(snaps[0], SnapshotOutcome::SkippedNonZfs { .. }));
    }

    // 5. Force-push (non-fast-forward) to protected `main` MUST be rejected.
    let diverged = root.path().join("diverged");
    run_git_ok(root.path(), &["clone", &url, &diverged.to_string_lossy()]);
    configure_repo_identity(&diverged, Some(&key_path));
    run_git_ok(&diverged, &["reset", "--hard", &initial_oid]);
    fs::write(diverged.join("alt.txt"), "diverged\n").expect("write alt");
    run_git_ok(&diverged, &["add", "alt.txt"]);
    run_git_ok(
        &diverged,
        &["commit", "-S", "-s", "-m", "feat: diverged history"],
    );
    let force_push = run_git(&diverged, &["push", "--force", "origin", "main"]);
    assert!(
        !force_push.status.success(),
        "force-push to protected main must fail"
    );
    let stderr = String::from_utf8_lossy(&force_push.stderr);
    assert!(
        stderr.contains("non-fast-forward push to protected ref denied"),
        "unexpected stderr: {stderr}"
    );
    assert_eq!(
        run_git_ok(&bare_repo, &["rev-parse", "refs/heads/main"]),
        signed_oid
    );

    server.abort();
}
