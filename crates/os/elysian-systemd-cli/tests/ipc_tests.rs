//! Unix-socket IPC client integration tests for `elysian-systemd-cli` (`DAB-3662`).

#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use elysian_systemd_cli::{
    CliTool, IpcConfig, IpcError, MAX_IPC_FRAME_BYTES, MAX_UNIX_SUN_PATH_BYTES, SystemState,
    build_notify_payload, dispatch_with_ipc, send_ipc_line, validate_socket_path,
};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ely-w32l-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn sock(&self, name: &str) -> String {
        self.path
            .join(name)
            .to_str()
            .expect("utf8 path")
            .to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn spawn_one_shot_server(sock_path: String, reply_line: String) -> thread::JoinHandle<String> {
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut line = String::new();
        let mut reader = BufReader::new(&stream);
        let _ = reader.read_line(&mut line);
        stream
            .write_all(reply_line.as_bytes())
            .expect("write reply");
        stream.write_all(b"\n").expect("write newline");
        stream.flush().expect("flush reply");
        line
    })
}

#[test]
fn mock_unix_socket_round_trips_systemctl_journalctl_loginctl() {
    let dir = TempDir::new("rt");
    let ctl_sock = dir.sock("control.sock");
    let jrn_sock = dir.sock("journal.sock");
    let log_sock = dir.sock("logind.sock");

    let ctl_srv = spawn_one_shot_server(
        ctl_sock.clone(),
        r#"{"ok":true,"stdout":"active\n","stderr":"","exit_code":0}"#.to_string(),
    );
    let jrn_srv = spawn_one_shot_server(
        jrn_sock.clone(),
        r#"{"ok":true,"stdout":"1 [6] sshd.service: started\n","stderr":"","exit_code":0}"#
            .to_string(),
    );
    let log_srv = spawn_one_shot_server(
        log_sock.clone(),
        r#"{"ok":true,"stdout":"SESSION UID SEAT STATE\n1 1000 seat0 active\n","stderr":"","exit_code":0}"#
            .to_string(),
    );

    let cfg = IpcConfig {
        control_socket: ctl_sock,
        journal_socket: jrn_sock,
        logind_socket: log_sock,
        notify_socket: None,
        timeout: Duration::from_secs(2),
        offline: false,
    };
    let mut state = SystemState::new("elysia-ipc");

    let sc = dispatch_with_ipc(
        CliTool::Systemctl,
        &["is-active", "sshd.service"],
        &mut state,
        &cfg,
    );
    assert_eq!(sc.exit_code, 0);
    assert_eq!(sc.stdout, "active\n");
    let ctl_req = ctl_srv.join().expect("join ctl server");
    assert!(ctl_req.contains(r#""tool":"systemctl""#));
    assert!(ctl_req.contains(r#""unit":"sshd.service""#));

    let jc = dispatch_with_ipc(
        CliTool::Journalctl,
        &["-u", "sshd.service", "-p", "6", "-n", "10", "-o", "short"],
        &mut state,
        &cfg,
    );
    assert_eq!(jc.exit_code, 0);
    assert!(jc.stdout.contains("sshd.service: started"));
    let jrn_req = jrn_srv.join().expect("join journal server");
    assert!(jrn_req.contains(r#""tool":"journalctl""#));
    assert!(jrn_req.contains(r#""priority":6"#));
    assert!(jrn_req.contains(r#""limit":10"#));

    let lc = dispatch_with_ipc(CliTool::Loginctl, &["list-sessions"], &mut state, &cfg);
    assert_eq!(lc.exit_code, 0);
    assert!(lc.stdout.contains("1 1000 seat0 active"));
    let log_req = log_srv.join().expect("join logind server");
    assert!(log_req.contains(r#""tool":"loginctl""#));
    assert!(log_req.contains(r#""cmd":"list-sessions""#));
}

#[test]
fn mock_unix_datagram_round_trips_systemd_notify() {
    let dir = TempDir::new("notify");
    let sock_path = dir.sock("notify.sock");
    let listener = UnixDatagram::bind(&sock_path).expect("bind notify socket");
    listener
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set timeout");

    let rx = thread::spawn(move || {
        let mut buf = [0u8; 1024];
        let (n, _) = listener.recv_from(&mut buf).expect("recv notify datagram");
        String::from_utf8(buf[..n].to_vec()).expect("utf8 payload")
    });

    let cfg = IpcConfig {
        notify_socket: Some(sock_path),
        ..IpcConfig::default()
    };
    let mut state = SystemState::new("elysia-notify");
    let out = dispatch_with_ipc(
        CliTool::SystemdNotify,
        &["--ready", "--status=serving", "--pid=42", "--stopping"],
        &mut state,
        &cfg,
    );
    assert_eq!(out.exit_code, 0);
    let received = rx.join().expect("join notify receiver");
    assert_eq!(received, "READY=1\nSTATUS=serving\nMAINPID=42\nSTOPPING=1");

    assert!(build_notify_payload(&["--pid=0"]).is_err());
    assert!(build_notify_payload(&["--unknown"]).is_err());
    assert!(build_notify_payload(&[]).is_err());
}

#[test]
fn offline_flag_and_absent_socket_fall_back_to_in_memory_state() {
    let dir = TempDir::new("fallback");
    let ctl_sock = dir.sock("control.sock");
    let missing_sock = dir.sock("does-not-exist.sock");
    let mut state = SystemState::new("elysia-fb");
    state.register_unit("net.service", "network").unwrap();

    // Absent socket falls back to in-memory state (net.service is inactive -> exit 3).
    let cfg_missing = IpcConfig {
        control_socket: missing_sock,
        ..IpcConfig::default()
    };
    let fb = dispatch_with_ipc(
        CliTool::Systemctl,
        &["is-active", "net.service"],
        &mut state,
        &cfg_missing,
    );
    assert_eq!(fb.exit_code, 3);
    assert_eq!(fb.stdout, "inactive\n");

    // --offline bypasses an existing socket entirely.
    let _ = fs::write(&ctl_sock, b"not-a-socket");
    let cfg_offline = IpcConfig {
        control_socket: ctl_sock,
        ..IpcConfig::default()
    };
    let off = dispatch_with_ipc(
        CliTool::Systemctl,
        &["--offline", "start", "net.service"],
        &mut state,
        &cfg_offline,
    );
    assert_eq!(off.exit_code, 0);
    let act = dispatch_with_ipc(
        CliTool::Systemctl,
        &["--offline", "is-active", "net.service"],
        &mut state,
        &cfg_offline,
    );
    assert_eq!(act.exit_code, 0);
    assert_eq!(act.stdout, "active\n");
}

#[test]
fn rejects_symlink_non_socket_oversized_reply_and_bad_paths() {
    let dir = TempDir::new("sec");
    let real_sock = dir.sock("real.sock");
    let sym_sock = dir.sock("sym.sock");
    let file_sock = dir.sock("regular.sock");
    let _listener = UnixListener::bind(&real_sock).expect("bind real socket");
    symlink(&real_sock, &sym_sock).expect("create symlink");
    fs::write(&file_sock, b"hello").expect("write regular file");

    let mut state = SystemState::new("elysia-sec");
    let cfg_sym = IpcConfig {
        control_socket: sym_sock,
        ..IpcConfig::default()
    };
    let sym_out = dispatch_with_ipc(CliTool::Systemctl, &["list-units"], &mut state, &cfg_sym);
    assert_eq!(sym_out.exit_code, 1);
    assert!(sym_out.stderr.contains("symlink"));

    let cfg_file = IpcConfig {
        control_socket: file_sock,
        ..IpcConfig::default()
    };
    let file_out = dispatch_with_ipc(CliTool::Systemctl, &["list-units"], &mut state, &cfg_file);
    assert_eq!(file_out.exit_code, 1);
    assert!(file_out.stderr.contains("not a unix socket"));

    // Oversized reply rejected before unbounded allocation.
    let big_sock = dir.sock("big.sock");
    let big_reply = "x".repeat(MAX_IPC_FRAME_BYTES + 128);
    let big_srv = spawn_one_shot_server(big_sock.clone(), big_reply);
    let err = send_ipc_line(&big_sock, "{}", Duration::from_secs(2)).expect_err("oversized");
    assert_eq!(err, IpcError::LimitExceeded("reply frame"));
    let _ = big_srv.join();

    // Path validation.
    let too_long = format!("/{}", "a".repeat(MAX_UNIX_SUN_PATH_BYTES));
    for bad in [
        "",
        "relative.sock",
        "@abstract",
        "/run/../etc/passwd",
        "/nix/store/foo/control.sock",
        "/run/bad\0sock",
        too_long.as_str(),
    ] {
        assert!(
            validate_socket_path(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}
