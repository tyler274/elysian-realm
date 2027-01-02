//! End-to-end hardened Unix socket IPC and auth tests for `elysian-dm` (`DAB-3663`).

use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use elysian_dm::MAX_AUTH_ATTEMPTS;
use elysian_dm::auth::{UserEntry, keyed_token_digest};
use elysian_dm::ipc::{
    DmState, MAX_IPC_LINE_BYTES, SharedDmServer, bind_unix_socket, cleanup_socket, serve_listener,
    validate_socket_path,
};
use elysian_dm::sessions::{SessionEntry, SessionKind};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("edm-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn seeded_state() -> DmState {
    let mut state = DmState::new(2, "elysian-realm".to_owned());
    state
        .auth
        .register_token("alice", b"helper-tok-42")
        .expect("register alice");
    state.set_power_token(b"power-tok-99");
    state.users.push(UserEntry {
        name: "alice".to_owned(),
        uid: 1000,
        gid: 100,
        home: "/home/alice".to_owned(),
        shell: "/bin/sh".to_owned(),
    });
    state.users.push(UserEntry {
        name: "nobody".to_owned(),
        uid: 65534,
        gid: 65534,
        home: "/nonexistent".to_owned(),
        shell: "/sbin/nologin".to_owned(),
    });
    state.sessions.push(SessionEntry {
        id: "elysian-kwin".to_owned(),
        name: "Elysian KWin".to_owned(),
        exec: "/usr/bin/elysian-kwin".to_owned(),
        try_exec: None,
        desktop_names: vec!["KDE".to_owned()],
        kind: SessionKind::Wayland,
        comment: None,
    });
    state
}

fn send_line(writer: &mut UnixStream, reader: &mut BufReader<UnixStream>, cmd: &str) -> String {
    writer.write_all(cmd.as_bytes()).expect("write cmd");
    writer.write_all(b"\n").expect("write newline");
    let mut line = String::new();
    reader.read_line(&mut line).expect("read reply");
    line.trim().to_owned()
}

#[test]
fn socket_path_validation_and_binding_hardening() {
    assert_eq!(
        validate_socket_path("/run/elysian-dm", "elysian-dm.sock").as_deref(),
        Ok("/run/elysian-dm/elysian-dm.sock")
    );
    for bad in [
        "/tmp/dm",
        "/TMP/dm",
        "/var/tmp/dm",
        "/home/alice",
        "/root/dm",
        "/nix/store/x",
        "/etc/dm",
        "/dev",
        "/run/../etc",
    ] {
        assert!(
            validate_socket_path(bad, "elysian-dm.sock").is_err(),
            "expected rejection for {bad}"
        );
    }
    let long_dir = format!("/run/{}", "d".repeat(100));
    assert!(validate_socket_path(&long_dir, "elysian-dm.sock").is_err());

    let dir = TempDir::new("hard");
    let sock = dir.path.join("dm.sock");
    let file = dir.path.join("regular");
    fs::write(&file, b"plain").expect("write regular");

    assert!(bind_unix_socket(&file).is_err());
    symlink(&file, &sock).expect("symlink");
    assert!(bind_unix_socket(&sock).is_err());
    fs::remove_file(&sock).expect("unlink symlink");

    fs::set_permissions(&dir.path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert!(bind_unix_socket(&sock).is_err());
    fs::set_permissions(&dir.path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let listener = bind_unix_socket(&sock).expect("bind");
    let meta = fs::symlink_metadata(&sock).expect("stat");
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
    drop(listener);
    cleanup_socket(&sock).expect("cleanup");
}

#[test]
fn full_ipc_auth_session_launch_replay_and_power_action() {
    let dir = TempDir::new("ipc");
    let sock = dir.path.join("dm.sock");
    let listener = bind_unix_socket(&sock).expect("bind");
    let shared = Arc::new(SharedDmServer::new(seeded_state(), 4));
    let srv_shared = Arc::clone(&shared);
    let server = thread::spawn(move || {
        serve_listener(listener, Duration::from_secs(2), srv_shared, Some(1))
    });

    let mut writer = UnixStream::connect(&sock).expect("connect");
    writer
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    let mut reader = BufReader::new(writer.try_clone().expect("clone"));

    let status = send_line(&mut writer, &mut reader, "status");
    assert!(status.contains(r#""ok":true"#));
    assert!(status.contains(r#""theme":"elysian-realm""#));
    assert!(status.contains(r#""users":1"#));

    let users = send_line(&mut writer, &mut reader, "list-users");
    assert!(users.contains(r#""name":"alice""#));
    assert!(!users.contains("nobody"));

    let sessions = send_line(&mut writer, &mut reader, "list-sessions");
    assert!(sessions.contains(r#""id":"elysian-kwin""#));

    // Unauthenticated launch fails closed.
    let unauth = send_line(
        &mut writer,
        &mut reader,
        "launch-session alice elysian-kwin",
    );
    assert!(unauth.contains(r#""error":"unauthenticated""#));

    // Valid authentication issues one-shot grant.
    let auth_ok = send_line(&mut writer, &mut reader, "authenticate alice helper-tok-42");
    assert!(auth_ok.contains(r#""ok":true"#));
    assert!(!auth_ok.contains("helper-tok-42"));

    let launch = send_line(
        &mut writer,
        &mut reader,
        "launch-session alice elysian-kwin seat0 4",
    );
    assert!(launch.contains(r#""ok":true"#));
    assert!(launch.contains(r#""vt":4"#));

    // Replay without re-authenticating fails closed.
    let replay = send_line(
        &mut writer,
        &mut reader,
        "launch-session alice elysian-kwin",
    );
    assert!(replay.contains(r#""error":"unauthenticated""#));

    // Power action requires privileged authorization token and enforces allowlist (M65-2).
    let unauth_pwr = send_line(&mut writer, &mut reader, "power-action reboot");
    assert!(unauth_pwr.contains(r#""error":"unauthorized_power_action""#));
    let wrong_pwr = send_line(&mut writer, &mut reader, "power-action reboot wrong-tok");
    assert!(wrong_pwr.contains(r#""error":"unauthorized_power_action""#));
    let bad_pwr = send_line(&mut writer, &mut reader, "power-action exec power-tok-99");
    assert!(bad_pwr.contains(r#""error":"unsupported_power_action""#));
    let ok_pwr = send_line(&mut writer, &mut reader, "power-action reboot power-tok-99");
    assert!(ok_pwr.contains(r#""ok":true"#));
    assert!(!ok_pwr.contains("power-tok-99"));

    writer.shutdown(Shutdown::Both).expect("shutdown");
    assert!(server.join().expect("join").is_ok());
    cleanup_socket(&sock).expect("cleanup");
}

#[test]
fn rate_limit_oversized_line_and_stalled_client_isolation() {
    let dir = TempDir::new("rl");
    let sock = dir.path.join("dm.sock");
    let listener = bind_unix_socket(&sock).expect("bind");
    let shared = Arc::new(SharedDmServer::new(seeded_state(), 3));
    let srv_shared = Arc::clone(&shared);
    let server = thread::spawn(move || {
        serve_listener(listener, Duration::from_millis(120), srv_shared, Some(3))
    });

    // Client 1 stalls without sending newline.
    let mut stalled = UnixStream::connect(&sock).expect("stalled connect");
    stalled.write_all(b"stat").expect("partial write");

    // Client 2 triggers rate limit immediately despite stalled Client 1.
    let mut c2 = UnixStream::connect(&sock).expect("c2 connect");
    c2.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut r2 = BufReader::new(c2.try_clone().expect("clone"));
    for _ in 1..MAX_AUTH_ATTEMPTS {
        let rep = send_line(&mut c2, &mut r2, "authenticate alice wrong");
        assert!(rep.contains(r#""error":"auth_rejected""#));
    }
    let locked = send_line(&mut c2, &mut r2, "authenticate alice wrong");
    assert!(locked.contains(r#""error":"rate_limited""#));
    c2.shutdown(Shutdown::Both).expect("c2 shutdown");

    // Client 3 sends an oversized line and is disconnected cleanly.
    let mut c3 = UnixStream::connect(&sock).expect("c3 connect");
    let oversized = vec![b'x'; MAX_IPC_LINE_BYTES + 16];
    let _ = c3.write_all(&oversized);
    c3.shutdown(Shutdown::Both).expect("c3 shutdown");

    assert!(server.join().expect("join").is_ok());
    assert_eq!(shared.active_clients(), 0);
    drop(stalled);
    cleanup_socket(&sock).expect("cleanup");
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn keyed_token_digest_matches_fips_180_4_sha256_kat() {
    // Expected digests are standard FIPS 180-4 SHA-256 over the length-prefixed
    // framing: b"elysian-dm-tok-v1\0" || be64(len(salt)) || salt || be64(len(token)) || token.
    let vectors: [(&[u8], &[u8], &str); 5] = [
        // 34-byte single-block empty input.
        (
            b"",
            b"",
            "583e14ebefd6e3524bcf80630e1980e788feb65d3d44b5e0a2cf12e33aab982b",
        ),
        // 37-byte single-block canonical "abc" token.
        (
            b"",
            b"abc",
            "174909fa1b3f3546baaabb63f3e7f968b27383755c6cbbd1c9f8e7f524c78749",
        ),
        // 42-byte single-block salted "abc" token.
        (
            b"alice",
            b"abc",
            "64d65d4136264af288153f2ded1e5162380e1f4aefc61dc0ec00da300f92e6a5",
        ),
        // 56-byte boundary input spilling padding + length trailer into block 2.
        (
            b"",
            b"0123456789abcdefghijkl",
            "f7c4416d00b5edc793eae3dd3f6a29a8b6bf673d57e57418717e8b4f90db7578",
        ),
        // 138-byte multi-block input spanning 3 SHA-256 compression blocks.
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            b"0123456789abcdef0123456789abcdef0123456789abcdef",
            "1da2466730eb637c3562bde2ac022478cf351344918ef092de9e3f797059f6f9",
        ),
    ];

    for (salt, token, expected_hex) in vectors {
        let actual = hex_digest(&keyed_token_digest(salt, token));
        assert_eq!(actual, expected_hex);
    }

    // Length-prefixed framing prevents boundary-shift collisions.
    assert_ne!(
        keyed_token_digest(b"ab", b"c"),
        keyed_token_digest(b"a", b"bc")
    );
}
