// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Differential interoperability tests verifying `elygit-transport` directly
//! against raw Wire Protocol v2 bytes emitted by upstream `git 2.56.1` and the
//! Smart HTTP/SSH command contracts of `elysian-forge-git`.

use elygit_core::object::HashAlgo;
use elygit_transport::pktline::decode_pkt_stream;
use elygit_transport::proto_v2::{
    encode_ls_refs_request, parse_ls_refs_response, parse_v2_server_greeting,
};
use elygit_transport::session::{TransportPhase, TransportSession};
use elygit_transport::url::{
    GitService, SshHostKeyPolicy, TlsPolicy, format_smart_http_info_refs_path,
    format_smart_http_service_path, format_ssh_exec_command, parse_remote_url,
    verify_tls_handshake,
};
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
            "elygit-transport-diff-{label}-{}-{id}",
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

fn git_ok(cwd: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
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
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn diff_parse_real_git_upload_pack_v2_greeting_and_ls_refs() {
    let tmp = TempDir::new("v2");
    let dir = tmp.path();

    git_ok(dir, &["init", "-b", "main"]);
    fs::write(dir.join("hello.txt"), "protocol v2\n").unwrap();
    git_ok(dir, &["add", "hello.txt"]);
    git_ok(dir, &["commit", "-m", "init"]);

    // Capture exact Wire Protocol v2 greeting emitted by upstream `git upload-pack`.
    let adv = Command::new("git")
        .current_dir(dir)
        .env("GIT_PROTOCOL", "version=2")
        .args(["upload-pack", "--advertise-refs", "."])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run git upload-pack --advertise-refs");
    assert!(
        adv.status.success(),
        "{}",
        String::from_utf8_lossy(&adv.stderr)
    );

    let frames = decode_pkt_stream(&adv.stdout).expect("decode real git v2 pkt-lines");
    let caps = parse_v2_server_greeting(&frames).expect("parse real git v2 greeting");
    assert!(caps.ls_refs, "upstream git must advertise ls-refs");
    assert!(caps.fetch, "upstream git must advertise fetch");
    assert_eq!(caps.object_format, HashAlgo::Sha1);

    // Send real Protocol v2 `ls-refs` request into `git upload-pack --stateless-rpc`.
    let req = encode_ls_refs_request(HashAlgo::Sha1, true, true, false, &["refs/heads/"]).unwrap();
    let mut child = Command::new("git")
        .current_dir(dir)
        .env("GIT_PROTOCOL", "version=2")
        .args(["upload-pack", "--stateless-rpc", "."])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git upload-pack");
    {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&req).unwrap();
    }
    let resp = child.wait_with_output().unwrap();
    assert!(
        resp.status.success(),
        "{}",
        String::from_utf8_lossy(&resp.stderr)
    );

    let resp_frames = decode_pkt_stream(&resp.stdout).expect("decode ls-refs response");
    let refs = parse_ls_refs_response(&resp_frames).expect("parse ls-refs refs");
    let ls_remote = String::from_utf8_lossy(&git_ok(dir, &["ls-remote", "--heads", "."]).stdout)
        .trim()
        .to_owned();
    let expected_hex = ls_remote.split('\t').next().unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].name, "refs/heads/main");
    assert_eq!(refs[0].oid.unwrap().to_hex_string(), expected_hex);

    // Drive TransportSession through complete lifecycle with strict TLS & SSH pin checks.
    let remote = parse_remote_url("https://forge.example.org/demo.git").unwrap();
    let pin = [0x42u8; 32];
    let tls_policy = TlsPolicy {
        pinned_sha256: Some(pin),
        ..TlsPolicy::default()
    };
    verify_tls_handshake(&tls_policy, 3, 4, true, &pin).unwrap();
    assert!(verify_tls_handshake(&tls_policy, 3, 3, true, &pin).is_err());

    let ssh_policy = SshHostKeyPolicy {
        pinned_ed25519_sha256: vec![pin],
    };
    ssh_policy.verify(true, &pin).unwrap();
    assert!(ssh_policy.verify(false, &pin).is_err());

    let mut session = TransportSession::new(remote);
    session.mark_peer_verified().unwrap();
    session.record_capabilities(caps).unwrap();
    session.begin_pack_stream().unwrap();
    session.complete().unwrap();
    session.close();
    assert_eq!(session.phase, TransportPhase::Closed);

    // Confirm exact elysian-forge-git URL & SSH exec command contract parity.
    assert_eq!(
        format_smart_http_info_refs_path("demo.git", GitService::UploadPack).unwrap(),
        "/demo.git/info/refs?service=git-upload-pack"
    );
    assert_eq!(
        format_smart_http_service_path("demo.git", GitService::ReceivePack).unwrap(),
        "/demo.git/git-receive-pack"
    );
    assert_eq!(
        format_ssh_exec_command(GitService::UploadPack, "demo.git").unwrap(),
        "git-upload-pack 'demo.git'"
    );
}
