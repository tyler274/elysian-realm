//! End-to-end IPC, runtime directory, hardening, and inhibitor tests for `elysian-logind`.

use std::fs::{self, DirBuilder, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use elysian_logind::LogindManager;
use elysian_logind::ipc::{
    LogindService, bind_hardened_socket, cleanup_user_runtime_dir, provision_user_runtime_dir,
    serve_listener, validate_socket_path,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "elysian-logind-{label}-{}-{stamp}-{seq}",
        std::process::id()
    ));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)
        .unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    path
}

fn send_cmd(sock: &Path, cmd: &str) -> String {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream.write_all(cmd.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    resp
}

#[test]
fn socket_validation_and_hardening_reject_unsafe_paths() {
    assert!(validate_socket_path(Path::new("relative.sock")).is_err());
    assert!(validate_socket_path(Path::new("/run/../etc/passwd")).is_err());
    assert!(validate_socket_path(Path::new("/nix/store/abc-logind/logind.sock")).is_err());
    assert!(validate_socket_path(Path::new(&format!("/run/{}.sock", "a".repeat(120)))).is_err());
    assert!(validate_socket_path(Path::new("/run/elysian-systemd/logind.sock")).is_ok());

    let root = temp_dir("harden");
    let sock_dir = root.join("sock");
    DirBuilder::new().mode(0o750).create(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, Permissions::from_mode(0o750)).unwrap();
    let sock = sock_dir.join("logind.sock");

    // World-accessible parent directory must be rejected.
    fs::set_permissions(&sock_dir, Permissions::from_mode(0o755)).unwrap();
    assert!(bind_hardened_socket(&sock).is_err());
    fs::set_permissions(&sock_dir, Permissions::from_mode(0o750)).unwrap();

    // Regular file at socket path must be rejected.
    fs::write(&sock, b"not a socket").unwrap();
    assert!(bind_hardened_socket(&sock).is_err());
    fs::remove_file(&sock).unwrap();

    // Symlink at socket path must be rejected.
    let target = root.join("real");
    fs::write(&target, b"target").unwrap();
    symlink(&target, &sock).unwrap();
    assert!(bind_hardened_socket(&sock).is_err());
    fs::remove_file(&sock).unwrap();

    // Valid directory succeeds with mode 0660.
    let _listener = bind_hardened_socket(&sock).unwrap();
    let mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn runtime_dir_provisioning_and_symlink_rejection() {
    let root = temp_dir("rtdir");
    let rt_base = root.join("run-user");

    let dir = provision_user_runtime_dir(&rt_base, 1000).unwrap();
    let meta = fs::symlink_metadata(&dir).unwrap();
    assert!(meta.file_type().is_dir());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    assert!(cleanup_user_runtime_dir(&rt_base, 1000).unwrap());
    assert!(!dir.exists());
    assert!(!cleanup_user_runtime_dir(&rt_base, 1000).unwrap());

    // Symlink planted at /run/user/2000 must be rejected on both create and cleanup.
    let decoy = root.join("decoy");
    fs::create_dir(&decoy).unwrap();
    let sym = rt_base.join("2000");
    symlink(&decoy, &sym).unwrap();
    assert!(provision_user_runtime_dir(&rt_base, 2000).is_err());
    assert!(cleanup_user_runtime_dir(&rt_base, 2000).is_err());
    assert!(decoy.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ipc_session_lifecycle_runtime_cleanup_and_inhibitors() {
    let root = temp_dir("ipc");
    let sock_dir = root.join("sock");
    let rt_base = root.join("run-user");
    DirBuilder::new().mode(0o750).create(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, Permissions::from_mode(0o750)).unwrap();
    let sock = sock_dir.join("logind.sock");

    let mut mgr = LogindManager::new();
    mgr.add_seat("seat0").unwrap();
    let svc = Arc::new(Mutex::new(LogindService::new(mgr, rt_base.clone())));
    let listener = bind_hardened_socket(&sock).unwrap();

    let server_svc = Arc::clone(&svc);
    let server = thread::spawn(move || serve_listener(listener, server_svc, Some(15)));

    // Create two sessions for uid 1000; runtime dir created with mode 0700.
    let r1 = send_cmd(&sock, "create-session uid=1000 seat=seat0 kind=graphical");
    assert!(r1.contains("\"ok\":true"), "{r1}");
    assert!(r1.contains("\"session_id\":1"), "{r1}");
    let user_dir = rt_base.join("1000");
    assert_eq!(
        fs::symlink_metadata(&user_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let r2 = send_cmd(&sock, "create-session uid=1000 seat=seat0 kind=tty");
    assert!(r2.contains("\"session_id\":2"), "{r2}");

    assert!(send_cmd(&sock, "activate-session id=1").contains("\"state\":\"active\""));
    assert!(send_cmd(&sock, "deactivate-session id=1").contains("\"state\":\"online\""));
    assert!(send_cmd(&sock, "list-seats").contains("\"seat0\""));
    assert!(send_cmd(&sock, "list-users").contains("1000"));
    assert!(send_cmd(&sock, "list-sessions").contains("\"id\":2"));

    // Closing session 1 leaves session 2 alive so /run/user/1000 stays present.
    let t1 = send_cmd(&sock, "terminate-session id=1 caller_uid=1000");
    assert!(t1.contains("\"runtime_cleaned\":false"), "{t1}");
    assert!(user_dir.exists());

    // Closing session 2 cleans /run/user/1000.
    let t2 = send_cmd(&sock, "terminate-session id=2 caller_uid=1000");
    assert!(t2.contains("\"runtime_cleaned\":true"), "{t2}");
    assert!(!user_dir.exists());

    // Inhibitor blocks poweroff until released; suspend remains allowed.
    let inh = send_cmd(&sock, "inhibit uid=1000 what=shutdown mode=block");
    assert!(inh.contains("\"inhibitor_id\":1"), "{inh}");
    assert!(send_cmd(&sock, "list-inhibitors").contains("\"id\":1"));
    assert!(send_cmd(&sock, "power-action action=poweroff").contains("\"blocked\":true"));
    assert!(send_cmd(&sock, "power-action action=suspend").contains("\"allowed\":true"));
    assert!(send_cmd(&sock, "release-inhibit id=1 caller_uid=1000").contains("\"ok\":true"));
    assert!(send_cmd(&sock, "power-action action=poweroff").contains("\"allowed\":true"));

    server.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&root);
}
