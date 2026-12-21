//! Pure-Rust loopback end-to-end integration tests for `elysian-realm`.
//!
//! Exercises the real in-crate networking and capability-broker stacks with
//! zero external binaries (`ssh`/`sftp`/`ssh-keygen`), zero root, and zero
//! hardcoded key material:
//! - Post-quantum SSH (`mlkem768x25519-sha256`) + sandboxed SFTP over
//!   `127.0.0.1` loopback using `russh::client` <-> `elysian_realm::ssh::server`.
//! - Live `capsudo` Unix-domain socket IPC framing and fail-closed validation
//!   (`elysian_realm::ocap::transport` + `capsudo`).
//! - `capcurl` URI/SSRF/loopback/private-IP and cross-origin redirect guards.
//! - `ssh::policy` + `ssh::remote` client argv hardening checks.
//!
//! Note: Kernel WireGuard (`Noise_IKpsk2`) and `nftables` stateful firewall
//! engines live in standalone `tyler274/Elysia` (`crates/libkernel-net-{wg,fw}`),
//! not in `elysian-realm`.

#![forbid(unsafe_code)]

use elysian_realm::ocap::capcurl::{CapcurlError, CapcurlPolicy, HttpMethod};
use elysian_realm::ocap::capsudo::{
    CapsudoCapability, CapsudoError, CapsudoRequest, validate_capsudo_request,
};
use elysian_realm::ocap::transport::{
    MAX_OCAP_FRAME_BYTES, OcapSocketResponse, bind_ocap_listener, send_ocap_request,
    serve_one_ocap_request,
};
use elysian_realm::ssh::policy::{KexAlgorithm, RemoteInstallSshProfile, SshPolicy};
use elysian_realm::ssh::remote::build_remote_ssh_args;
use elysian_realm::ssh::server::{ElysianSshServer, SshServerConfig, spawn_sshd_on_listener};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Preferred, cipher, compression, kex, mac};
use russh_sftp::client::SftpSession;
use ssh_key::Algorithm as SshKeyAlgorithm;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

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

fn ephemeral_ed25519_keypair(comment: &str) -> PrivateKey {
    let mut seed = [0u8; 32];
    File::open("/dev/urandom")
        .expect("open /dev/urandom")
        .read_exact(&mut seed)
        .expect("read random seed");
    let kp = Ed25519Keypair::from_seed(&seed);
    PrivateKey::new(KeypairData::Ed25519(kp), comment).expect("build Ed25519 private key")
}

struct PinHostKeyHandler {
    expected_host_key: russh::keys::PublicKey,
}

impl russh::client::Handler for PinHostKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let ok = matches!(
            server_public_key,
            PublicKeyOrCertificate::PublicKey { key, .. }
                if key.key_data() == self.expected_host_key.key_data()
        );
        Ok(ok)
    }
}

fn client_config(kex_list: Vec<kex::Name>) -> Arc<russh::client::Config> {
    let preferred = Preferred {
        kex: Cow::Owned(kex_list),
        key: Cow::Owned(vec![SshKeyAlgorithm::Ed25519]),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Owned(vec![cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]),
        mac: Cow::Owned(vec![mac::HMAC_SHA256_ETM, mac::HMAC_SHA512_ETM]),
        compression: Cow::Owned(vec![compression::NONE]),
    };
    Arc::new(russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(10)),
        preferred,
        ..russh::client::Config::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_pq_loopback_client_server_and_sftp_jail() {
    let tmp = TempDirGuard::new("elysian-ssh-loopback");
    let sftp_root = tmp.path().join("sftp-root");
    fs::create_dir_all(&sftp_root).expect("create sftp root");
    let seeded_path = sftp_root.join("hello.txt");
    let seeded_bytes = b"elysian-pq-loopback-ok\n";
    fs::write(&seeded_path, seeded_bytes).expect("seed file");

    let host_key = ephemeral_ed25519_keypair("loopback-host");
    let auth_key = ephemeral_ed25519_keypair("loopback-authorized");
    let unauth_key = ephemeral_ed25519_keypair("loopback-unauthorized");
    let wrong_host_key = ephemeral_ed25519_keypair("loopback-wrong-host");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback ssh listener");
    let addr = listener.local_addr().expect("listener addr");

    let policy = SshPolicy {
        port: addr.port(),
        require_pq_kex: true,
        ..SshPolicy::default()
    };
    let srv_cfg = SshServerConfig {
        policy,
        host_key: host_key.clone(),
        authorized_keys: vec![auth_key.public_key().clone()],
        sftp_root: sftp_root.clone(),
        allow_sftp_write: false,
        bind_addr: addr,
        max_tracked_peers: 64,
    };
    let russh_cfg = srv_cfg.to_russh_config().expect("server config");
    let mut server = ElysianSshServer::new(&srv_cfg).expect("init ssh server");
    let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
    let srv_task = tokio::spawn(async move {
        let running = spawn_sshd_on_listener(&mut server, russh_cfg, &listener);
        let _ = handle_tx.send(running.handle());
        running.await
    });
    let srv_handle = handle_rx.await.expect("receive server handle");

    // 1. Classical-only KEX client must be rejected when require_pq_kex = true.
    let classical_res = russh::client::connect(
        client_config(vec![kex::CURVE25519]),
        addr,
        PinHostKeyHandler {
            expected_host_key: host_key.public_key().clone(),
        },
    )
    .await;
    assert!(
        classical_res.is_err(),
        "classical-only KEX must be refused when require_pq_kex is enabled"
    );

    // 2. Host key mismatch must fail closed during handshake.
    let bad_host_res = russh::client::connect(
        client_config(vec![kex::MLKEM768X25519_SHA256]),
        addr,
        PinHostKeyHandler {
            expected_host_key: wrong_host_key.public_key().clone(),
        },
    )
    .await;
    assert!(
        bad_host_res.is_err(),
        "mismatched host key must abort handshake"
    );

    // 3. PQ KEX connects cleanly; password auth and unauthorized key must fail.
    let mut session = russh::client::connect(
        client_config(vec![kex::MLKEM768X25519_SHA256]),
        addr,
        PinHostKeyHandler {
            expected_host_key: host_key.public_key().clone(),
        },
    )
    .await
    .expect("PQ mlkem768x25519-sha256 loopback connect");

    let pw_res = session
        .authenticate_password("tester", "not-allowed")
        .await
        .expect("password auth reply");
    assert!(!pw_res.success(), "password auth must be rejected");

    let unauth_res = session
        .authenticate_publickey(
            "tester",
            PrivateKeyWithHashAlg::new(Arc::new(unauth_key), None),
        )
        .await
        .expect("unauthorized key reply");
    assert!(
        !unauth_res.success(),
        "unauthorized Ed25519 key must be rejected"
    );

    // 4. Authorized Ed25519 key succeeds.
    let auth_res = session
        .authenticate_publickey(
            "tester",
            PrivateKeyWithHashAlg::new(Arc::new(auth_key), None),
        )
        .await
        .expect("authorized key reply");
    assert!(auth_res.success(), "authorized Ed25519 key must succeed");

    // 5. Non-SFTP exec must be rejected fail-closed (server sends Failure / closes channel).
    let mut exec_ch = session
        .channel_open_session()
        .await
        .expect("open exec channel");
    if exec_ch.exec(true, "id").await.is_ok() {
        let mut denied = false;
        while let Some(msg) = tokio::time::timeout(Duration::from_secs(3), exec_ch.wait())
            .await
            .expect("exec reply timeout")
        {
            match msg {
                russh::ChannelMsg::Failure | russh::ChannelMsg::Close => {
                    denied = true;
                    break;
                }
                russh::ChannelMsg::Success | russh::ChannelMsg::Data { .. } => {
                    panic!("arbitrary exec must never succeed or emit data: {msg:?}");
                }
                _ => {}
            }
        }
        assert!(
            denied,
            "arbitrary exec must receive Failure or Close from hardened sshd"
        );
    }

    // 6. Sandboxed SFTP subsystem works for allowed reads and denies traversal + writes.
    let sftp_ch = session
        .channel_open_session()
        .await
        .expect("open sftp channel");
    sftp_ch
        .request_subsystem(true, "sftp")
        .await
        .expect("request sftp subsystem");
    let sftp = SftpSession::new(sftp_ch.into_stream())
        .await
        .expect("init SFTP session");

    let entries: Vec<String> = sftp
        .read_dir("/")
        .await
        .expect("list sftp root")
        .map(|e| e.file_name())
        .collect();
    assert!(
        entries.iter().any(|n| n == "hello.txt"),
        "seeded file must appear in SFTP root listing: {entries:?}"
    );

    let data = sftp.read("/hello.txt").await.expect("read seeded file");
    assert_eq!(data, seeded_bytes);

    assert!(
        sftp.read("/../../etc/passwd").await.is_err(),
        "SFTP path traversal must be denied"
    );
    assert!(
        sftp.write("/blocked.txt", b"no-write").await.is_err(),
        "SFTP write must be denied when allow_sftp_write is false"
    );

    let _ = sftp.close().await;
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "done", "en")
        .await;
    srv_handle.shutdown("test complete".to_string());
    let _ = tokio::time::timeout(Duration::from_secs(5), srv_task).await;
}

fn write_raw_frame(stream: &mut UnixStream, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("len u32");
    stream.write_all(&len.to_le_bytes()).expect("write len");
    stream.write_all(payload).expect("write payload");
    stream.flush().expect("flush");
}

fn read_raw_frame(stream: &mut UnixStream) -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).expect("read len");
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).expect("read payload");
    buf
}

#[test]
fn capsudo_unix_socket_loopback_broker_e2e() {
    let tmp = TempDirGuard::new("elysian-capsudo-loopback");
    let sock_path = tmp.path().join("broker.sock");
    let cap = CapsudoCapability {
        socket_path: sock_path.to_str().expect("utf8 sock").to_string(),
        executable: "/run/current-system/sw/bin/zpool".to_string(),
        allowed_args: vec!["status".to_string(), "-x".to_string(), "rpool".to_string()],
        allowed_env_keys: vec!["LC_ALL".to_string()],
        pinned_cwd: Some("/".to_string()),
        max_args: 4,
    };

    let listener = bind_ocap_listener(&cap).expect("bind capsudo listener");
    let cap_srv = cap.clone();
    // Handle 4 sequential connections: valid request, bad-magic frame,
    // forbidden-arg raw request, and oversized-length frame.
    let srv = thread::spawn(move || {
        let r1 = serve_one_ocap_request(&listener, &cap_srv).expect("serve valid");
        let r2 = serve_one_ocap_request(&listener, &cap_srv).expect("serve malformed");
        let r3 = serve_one_ocap_request(&listener, &cap_srv).expect("serve forbidden arg");
        let r4 = serve_one_ocap_request(&listener, &cap_srv);
        (r1, r2, r3, r4)
    });

    // 1. Valid request succeeds end-to-end.
    let mut env = BTreeMap::new();
    env.insert("LC_ALL".to_string(), "C".to_string());
    let valid_req = CapsudoRequest {
        executable: cap.executable.clone(),
        args: vec!["status".to_string(), "-x".to_string(), "rpool".to_string()],
        env,
        cwd: Some("/".to_string()),
    };
    let ok_reply = send_ocap_request(&cap, &valid_req).expect("send valid request");
    assert!(
        matches!(
            ok_reply,
            OcapSocketResponse::Accepted { status_code: 0, .. }
        ),
        "expected Accepted, got {ok_reply:?}"
    );

    // Client-side fail-closed refusal checks (before touching socket).
    let mut bad_env = BTreeMap::new();
    bad_env.insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
    assert_eq!(
        validate_capsudo_request(
            &cap,
            &CapsudoRequest {
                env: bad_env,
                ..valid_req.clone()
            }
        ),
        Err(CapsudoError::EnvNotAllowlisted)
    );
    assert_eq!(
        validate_capsudo_request(
            &cap,
            &CapsudoRequest {
                executable: "/bin/sh".to_string(),
                ..valid_req.clone()
            }
        ),
        Err(CapsudoError::ExecutableMismatch)
    );
    assert_eq!(
        CapsudoCapability {
            executable: "/bin/sh".to_string(),
            ..cap.clone()
        }
        .validate(),
        Err(CapsudoError::ForbiddenExecutable)
    );
    assert_eq!(
        validate_capsudo_request(
            &cap,
            &CapsudoRequest {
                args: vec!["--passphrase=secret".to_string()],
                ..valid_req.clone()
            }
        ),
        Err(CapsudoError::ForbiddenArg)
    );

    // 2. Malformed raw frame returns Denied from broker.
    let mut s2 = UnixStream::connect(&sock_path).expect("connect s2");
    write_raw_frame(&mut s2, b"BAD!");
    let d2 = OcapSocketResponse::decode(&read_raw_frame(&mut s2)).expect("decode d2");
    assert!(matches!(d2, OcapSocketResponse::Denied { .. }));

    // 3. Valid wire frame with non-allowlisted arg bypasses client check and is Denied by server.
    let evil_req = CapsudoRequest {
        args: vec!["destroy".to_string(), "rpool".to_string()],
        ..valid_req
    };
    let mut s3 = UnixStream::connect(&sock_path).expect("connect s3");
    write_raw_frame(&mut s3, &evil_req.encode().expect("encode evil req"));
    let d3 = OcapSocketResponse::decode(&read_raw_frame(&mut s3)).expect("decode d3");
    assert!(matches!(d3, OcapSocketResponse::Denied { .. }));

    // 4. Oversized frame header is rejected cleanly without allocation spike.
    let mut s4 = UnixStream::connect(&sock_path).expect("connect s4");
    let too_big = u32::try_from(MAX_OCAP_FRAME_BYTES + 1).expect("u32");
    s4.write_all(&too_big.to_le_bytes()).expect("write big len");
    s4.flush().expect("flush s4");
    drop(s4);

    let (r1, r2, r3, r4) = srv.join().expect("broker thread");
    assert!(matches!(
        r1,
        OcapSocketResponse::Accepted { status_code: 0, .. }
    ));
    assert!(matches!(r2, OcapSocketResponse::Denied { .. }));
    assert!(matches!(r3, OcapSocketResponse::Denied { .. }));
    assert!(r4.is_err(), "oversized frame length must return Err");
}

#[test]
fn capcurl_policy_and_ssh_remote_argv_fail_closed() {
    let mut policy = CapcurlPolicy::https_read_only("api.elysian-realm.example", "/v1/");
    policy.max_redirects = 1;

    let origin = policy
        .check_request(
            HttpMethod::Get,
            "https://api.elysian-realm.example/v1/status",
        )
        .expect("allowed HTTPS GET");
    assert_eq!(origin.port, 443);

    assert_eq!(
        policy.check_request(
            HttpMethod::Get,
            "http://api.elysian-realm.example/v1/status"
        ),
        Err(CapcurlError::SchemeDenied)
    );
    assert_eq!(
        policy.check_request(
            HttpMethod::Get,
            "https://user:pass@api.elysian-realm.example/v1/status"
        ),
        Err(CapcurlError::EmbeddedCredentialsRefused)
    );
    for blocked in [
        "https://127.0.0.1/v1/status",
        "https://localhost/v1/status",
        "https://169.254.169.254/v1/latest",
        "https://10.0.0.1/v1/status",
        "https://192.168.1.1/v1/status",
        "https://[::1]/v1/status",
        "https://[::ffff:127.0.0.1]/v1/status",
        "https://[fe80::1]/v1/status",
        "https://[fc00::1]/v1/status",
    ] {
        assert_eq!(
            policy.check_request(HttpMethod::Get, blocked),
            Err(CapcurlError::PrivateAddressDenied),
            "expected PrivateAddressDenied for {blocked}"
        );
    }
    assert_eq!(
        policy.check_request(
            HttpMethod::Get,
            "https://api.elysian-realm.example:8443/v1/status"
        ),
        Err(CapcurlError::PortDenied)
    );
    assert_eq!(
        policy.check_request(
            HttpMethod::Get,
            "https://api.elysian-realm.example/v1/../secret"
        ),
        Err(CapcurlError::PathDenied)
    );
    assert_eq!(
        policy.check_request(
            HttpMethod::Post,
            "https://api.elysian-realm.example/v1/status"
        ),
        Err(CapcurlError::MethodDenied)
    );
    assert_eq!(
        policy.check_redirect(
            HttpMethod::Get,
            &origin,
            "https://evil.example/v1/status",
            0
        ),
        Err(CapcurlError::HostDenied)
    );
    assert!(
        policy
            .check_redirect(
                HttpMethod::Get,
                &origin,
                "https://api.elysian-realm.example/v1/next",
                0
            )
            .is_ok()
    );
    assert_eq!(
        policy.check_redirect(
            HttpMethod::Get,
            &origin,
            "https://api.elysian-realm.example/v1/next",
            1
        ),
        Err(CapcurlError::RedirectDenied)
    );

    // SSH policy + remote argv builder invariants.
    let ssh_policy = SshPolicy::default();
    assert!(
        ssh_policy
            .check_kex(KexAlgorithm::MlKem768X25519Sha256)
            .is_ok()
    );
    assert!(
        ssh_policy
            .check_kex(KexAlgorithm::Curve25519Sha256)
            .is_err()
    );
    assert!(ssh_policy.check_kex(KexAlgorithm::LegacyOrUnknown).is_err());

    let profile = RemoteInstallSshProfile::default();
    let argv = build_remote_ssh_args(&profile, "installer", "127.0.0.1", None)
        .expect("build hardened remote ssh argv");
    assert!(argv.iter().any(|a| a.contains("mlkem768x25519-sha256")));
    assert!(argv.iter().any(|a| a == "StrictHostKeyChecking=yes"));
    assert!(build_remote_ssh_args(&profile, "installer", "bad;host", None).is_err());
    assert!(build_remote_ssh_args(&profile, "installer", "127.0.0.1", Some("../key")).is_err());
}
