//! Real OpenSSH (`ssh` / `sftp`) client interoperability tests against `elysian-realm sshd`.
//!
//! Uses ephemeral temporary Ed25519 keys generated at test runtime (deleted on drop)
//! and never prints or commits key material. Skips cleanly if `ssh`, `sftp`, or
//! `ssh-keygen` is unavailable on `PATH`.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tool_available(name: &str) -> bool {
    Command::new(name)
        .arg("-V")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn ssh_supports_mlkem_pq_kex() -> bool {
    Command::new("ssh")
        .args(["-Q", "kex"])
        .output()
        .ok()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|line| line.trim() == "mlkem768x25519-sha256")
        })
        .unwrap_or(false)
}

fn allocate_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local_addr").port();
    drop(listener);
    port
}

fn wait_for_port(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for elysian-realm sshd on 127.0.0.1:{port}");
}

fn keygen_ed25519(out_path: &Path, comment: &str) {
    let status = Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            comment,
            "-f",
            out_path.to_str().expect("utf8 path"),
        ])
        .status()
        .expect("run ssh-keygen");
    assert!(status.success(), "ssh-keygen failed for {comment}");
}

fn spawn_sshd(
    port: u16,
    host_key: &Path,
    authorized_keys: &Path,
    sftp_root: &Path,
    allow_classical_kex: bool,
) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_elysian-realm");
    let mut cmd = Command::new(bin);
    cmd.args([
        "sshd",
        "--bind",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--host-key",
        host_key.to_str().expect("utf8 path"),
        "--authorized-keys",
        authorized_keys.to_str().expect("utf8 path"),
        "--sftp-root",
        sftp_root.to_str().expect("utf8 path"),
    ]);
    if allow_classical_kex {
        cmd.arg("--allow-classical-kex");
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let child = cmd.spawn().expect("spawn elysian-realm sshd");
    wait_for_port(port, Duration::from_secs(5));
    ChildGuard(child)
}

#[test]
fn openssh_client_interop_pq_kex_auth_and_sandboxed_sftp() {
    if !tool_available("ssh") || !tool_available("sftp") || !tool_available("ssh-keygen") {
        eprintln!("skipping openssh_interop: ssh/sftp/ssh-keygen not found on PATH");
        return;
    }

    let tmp = TempDirGuard::new("elysian-openssh-interop");
    let sftp_root = tmp.path().join("sftp-root");
    let outside = tmp.path().join("outside.txt");
    let dl_dir = tmp.path().join("downloads");
    fs::create_dir_all(&sftp_root).expect("create sftp root");
    fs::create_dir_all(&dl_dir).expect("create downloads dir");

    let payload = b"openssh-interop-pq-sftp-ok\n";
    fs::write(sftp_root.join("hello.txt"), payload).expect("seed hello.txt");
    fs::write(&outside, b"must-not-escape\n").expect("seed outside.txt");
    let upload_src = tmp.path().join("upload.txt");
    fs::write(&upload_src, b"blocked-write\n").expect("seed upload.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, sftp_root.join("escape")).expect("create escape symlink");

    let host_key = tmp.path().join("host_ed25519");
    let allowed_key = tmp.path().join("allowed_ed25519");
    let denied_key = tmp.path().join("denied_ed25519");
    keygen_ed25519(&host_key, "host@interop");
    keygen_ed25519(&allowed_key, "allowed@interop");
    keygen_ed25519(&denied_key, "denied@interop");

    let allowed_pub =
        fs::read_to_string(tmp.path().join("allowed_ed25519.pub")).expect("read allowed pubkey");
    let auth_keys = tmp.path().join("authorized_keys");
    fs::write(&auth_keys, &allowed_pub).expect("write authorized_keys");

    let host_pub =
        fs::read_to_string(tmp.path().join("host_ed25519.pub")).expect("read host pubkey");
    let host_pub_fields: Vec<&str> = host_pub.split_whitespace().collect();
    assert!(host_pub_fields.len() >= 2, "valid host pubkey line");

    let pq_port = allocate_loopback_port();
    let _pq_server = spawn_sshd(pq_port, &host_key, &auth_keys, &sftp_root, false);

    let known_hosts_pq = tmp.path().join("known_hosts_pq");
    fs::write(
        &known_hosts_pq,
        format!(
            "[127.0.0.1]:{pq_port} {} {}\n",
            host_pub_fields[0], host_pub_fields[1]
        ),
    )
    .expect("write known_hosts");

    // 1. Classical-only KEX must be rejected by default PQ-enforcing sshd.
    let classical_out = Command::new("ssh")
        .args([
            "-o",
            "KexAlgorithms=curve25519-sha256",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts_pq.display()),
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            allowed_key.to_str().unwrap(),
            "-p",
            &pq_port.to_string(),
            "cyrene@127.0.0.1",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ssh classical-only check");
    assert!(
        !classical_out.success(),
        "classical-only KEX must be rejected when require_pq_kex=true"
    );

    let has_pq = ssh_supports_mlkem_pq_kex();
    let (test_port, known_hosts, kex_alg, _fallback_server) = if has_pq {
        (pq_port, known_hosts_pq, "mlkem768x25519-sha256", None)
    } else {
        eprintln!(
            "note: host OpenSSH lacks mlkem768x25519-sha256; running SFTP/auth interop with --allow-classical-kex"
        );
        let fb_port = allocate_loopback_port();
        let fb_srv = spawn_sshd(fb_port, &host_key, &auth_keys, &sftp_root, true);
        let kh = tmp.path().join("known_hosts_fb");
        fs::write(
            &kh,
            format!(
                "[127.0.0.1]:{fb_port} {} {}\n",
                host_pub_fields[0], host_pub_fields[1]
            ),
        )
        .expect("write fallback known_hosts");
        (fb_port, kh, "curve25519-sha256", Some(fb_srv))
    };

    // 2. Password auth must be rejected.
    let pw_status = Command::new("ssh")
        .args([
            "-o",
            &format!("KexAlgorithms={kex_alg}"),
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PasswordAuthentication=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts.display()),
            "-p",
            &test_port.to_string(),
            "cyrene@127.0.0.1",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ssh password rejection check");
    assert!(!pw_status.success(), "password auth must be rejected");

    // 3. Unauthorized Ed25519 key must be rejected.
    let denied_status = Command::new("ssh")
        .args([
            "-o",
            &format!("KexAlgorithms={kex_alg}"),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts.display()),
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            denied_key.to_str().unwrap(),
            "-p",
            &test_port.to_string(),
            "cyrene@127.0.0.1",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ssh denied key check");
    assert!(
        !denied_status.success(),
        "unauthorized Ed25519 key must be rejected"
    );

    // 4. Authorized Ed25519 key succeeds auth, but exec/shell is refused fail-closed.
    let exec_status = Command::new("ssh")
        .args([
            "-o",
            &format!("KexAlgorithms={kex_alg}"),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts.display()),
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            allowed_key.to_str().unwrap(),
            "-p",
            &test_port.to_string(),
            "cyrene@127.0.0.1",
            "id",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run ssh exec rejection check");
    assert!(
        !exec_status.success(),
        "remote exec/shell must be refused fail-closed"
    );

    // 5. Real OpenSSH sftp: ls / and get /hello.txt succeed with exact bytes.
    let dl_hello = dl_dir.join("hello.txt");
    let ok_batch = tmp.path().join("sftp_ok.batch");
    fs::write(
        &ok_batch,
        format!("ls /\nget /hello.txt {}\n", dl_hello.display()),
    )
    .expect("write sftp ok batch");
    let sftp_ok = Command::new("sftp")
        .args([
            "-o",
            &format!("KexAlgorithms={kex_alg}"),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts.display()),
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            allowed_key.to_str().unwrap(),
            "-P",
            &test_port.to_string(),
            "-b",
            ok_batch.to_str().unwrap(),
            "cyrene@127.0.0.1",
        ])
        .output()
        .expect("run sftp ls/get");
    assert!(
        sftp_ok.status.success(),
        "sftp ls/get failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sftp_ok.stdout),
        String::from_utf8_lossy(&sftp_ok.stderr)
    );
    assert!(
        String::from_utf8_lossy(&sftp_ok.stdout).contains("hello.txt"),
        "sftp ls / output must contain hello.txt"
    );
    assert_eq!(
        fs::read(&dl_hello).expect("read downloaded hello.txt"),
        payload
    );

    // 6. Real OpenSSH sftp read-only write denial, traversal denial, symlink escape denial.
    for (name, batch_cmd, forbidden_out) in [
        (
            "write_denied",
            format!("put {} /blocked.txt\n", upload_src.display()),
            Some(sftp_root.join("blocked.txt")),
        ),
        (
            "traversal_denied",
            format!("get ../outside.txt {}\n", dl_dir.join("trav.txt").display()),
            Some(dl_dir.join("trav.txt")),
        ),
        (
            "symlink_escape_denied",
            format!("get /escape {}\n", dl_dir.join("esc.txt").display()),
            Some(dl_dir.join("esc.txt")),
        ),
    ] {
        let batch_path = tmp.path().join(format!("{name}.batch"));
        fs::write(&batch_path, batch_cmd).expect("write negative batch");
        let out = Command::new("sftp")
            .args([
                "-o",
                &format!("KexAlgorithms={kex_alg}"),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                &format!("UserKnownHostsFile={}", known_hosts.display()),
                "-o",
                "IdentitiesOnly=yes",
                "-i",
                allowed_key.to_str().unwrap(),
                "-P",
                &test_port.to_string(),
                "-b",
                batch_path.to_str().unwrap(),
                "cyrene@127.0.0.1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run negative sftp batch");
        assert!(!out.success(), "sftp negative case {name} must fail");
        if let Some(p) = forbidden_out {
            assert!(!p.exists(), "sftp negative case {name} created {p:?}");
        }
    }
}
