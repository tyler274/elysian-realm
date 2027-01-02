//! Integration tests for `elysian-sysdaemons` execution, IPC, and DNS stub responder.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::UdpSocket;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink as unix_symlink};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use elysian_sysdaemons::exec::{
    DNS_CLASS_IN, DNS_RCODE_FORMAT_ERROR, DNS_RCODE_NOT_IMPLEMENTED, DNS_RCODE_NXDOMAIN,
    DNS_RCODE_OK, DNS_TYPE_A, DNS_TYPE_AAAA, MAX_DNS_PACKET_BYTES, MAX_IPC_LINE_BYTES,
    MAX_UNIX_SOCKET_PATH_BYTES, TmpfilesAction, apply_sysusers, bind_safe_unix_listener,
    execute_tmpfiles, parse_sysusers, serve_hostnamed_listener, serve_resolved_udp,
    serve_resolved_unix, serve_timedated_listener, validate_unix_socket_path,
};
use elysian_sysdaemons::{
    ChassisKind, DnsCache, HostnameState, SYS_ID_MIN, TimedateState, parse_tmpfiles,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("elysian-sysdaemons-{label}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&path);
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

fn encode_dns_query(id: u16, name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&qclass.to_be_bytes());
    pkt
}

#[cfg(unix)]
fn send_ipc(sock: &Path, line: &str) -> String {
    let mut stream = UnixStream::connect(sock).expect("connect unix socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    stream.write_all(line.as_bytes()).expect("write request");
    stream.write_all(b"\n").expect("write newline");
    stream.flush().expect("flush");
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader.read_line(&mut reply).expect("read reply");
    reply.trim().to_string()
}

#[test]
fn tmpfiles_create_clean_remove_and_modes() {
    let root = TempDir::new("tmpfiles");
    let rules = parse_tmpfiles(concat!(
        "d /run/elysian 0750 root root -\n",
        "D /run/elysian/clean 0700 root root -\n",
        "f /run/elysian/state 0640 root root - hello\n",
        "w /run/elysian/clean/stale 0600 root root - bye\n",
        "L /run/elysian/link - - - - /run/elysian/state\n",
        "r /run/elysian/state\n",
    ))
    .expect("parse tmpfiles");

    let rep = execute_tmpfiles(root.path(), &rules, TmpfilesAction::Create).expect("create");
    assert_eq!(rep.applied, 5);
    assert_eq!(rep.skipped, 1);
    assert_eq!(
        fs::read_to_string(root.path().join("run/elysian/state")).expect("read state"),
        "hello"
    );
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(root.path().join("run/elysian"))
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o750);
        let file_mode = fs::metadata(root.path().join("run/elysian/state"))
            .expect("stat file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o640);
    }

    let clean_rep = execute_tmpfiles(root.path(), &rules, TmpfilesAction::Clean).expect("clean");
    assert_eq!(clean_rep.removed, 1);
    assert!(!root.path().join("run/elysian/clean/stale").exists());

    let rm_rep = execute_tmpfiles(root.path(), &rules, TmpfilesAction::Remove).expect("remove");
    assert_eq!(rm_rep.removed, 2);
    assert!(!root.path().join("run/elysian/state").exists());
    assert!(!root.path().join("run/elysian/clean").exists());
}

#[cfg(unix)]
#[test]
fn tmpfiles_rejects_symlink_ancestor_escape() {
    let root = TempDir::new("tmpfiles-sym");
    let outside = TempDir::new("tmpfiles-outside");
    let run_dir = root.path().join("run");
    fs::create_dir_all(&run_dir).expect("create run dir");
    unix_symlink(outside.path(), run_dir.join("escape")).expect("create symlink");

    let rules = parse_tmpfiles("w /run/escape/pwn 0600 root root - bad").expect("parse");
    assert!(execute_tmpfiles(root.path(), &rules, TmpfilesAction::Create).is_err());
    assert!(!outside.path().join("pwn").exists());
}

#[test]
fn sysusers_dry_run_apply_and_idempotency() {
    let root = TempDir::new("sysusers");
    let specs = parse_sysusers(concat!(
        "# comment\n",
        "u journald - \"Journal\" /var/log/journal\n",
        "g adm -\n",
        "m journald adm\n",
    ))
    .expect("parse sysusers");

    let dry = apply_sysusers(root.path(), &specs, true).expect("dry run");
    assert!(dry.dry_run);
    assert_eq!(dry.users, vec![("journald".to_string(), SYS_ID_MIN)]);
    assert!(!root.path().join("etc/passwd").exists());

    let applied = apply_sysusers(root.path(), &specs, false).expect("apply");
    assert!(!applied.dry_run);
    let passwd = fs::read_to_string(root.path().join("etc/passwd")).expect("passwd");
    let group = fs::read_to_string(root.path().join("etc/group")).expect("group");
    assert!(passwd.contains(&format!("journald:x:{SYS_ID_MIN}:{SYS_ID_MIN}:")));
    assert!(group.contains("adm:x:"));
    assert!(group.contains("journald"));

    let rerun = apply_sysusers(root.path(), &specs, false).expect("rerun");
    assert_eq!(rerun.users[0].1, SYS_ID_MIN);
    assert_eq!(
        fs::read_to_string(root.path().join("etc/passwd"))
            .expect("passwd rerun")
            .lines()
            .count(),
        1
    );

    assert!(parse_sysusers("u bad - \"evil:0:0\" /nonexistent").is_err());
}

#[cfg(unix)]
#[test]
fn sysusers_rejects_symlink_etc() {
    let root = TempDir::new("sysusers-sym");
    let outside = TempDir::new("sysusers-outside");
    unix_symlink(outside.path(), root.path().join("etc")).expect("symlink etc");
    let specs = parse_sysusers("g wheel -").expect("parse");
    assert!(apply_sysusers(root.path(), &specs, false).is_err());
    assert!(!outside.path().join("group").exists());
}

#[cfg(unix)]
#[test]
fn hostnamed_unix_ipc_roundtrip() {
    let dir = TempDir::new("hostnamed");
    let sock = dir.path().join("hostnamed.sock");
    let listener = bind_safe_unix_listener(&sock).expect("bind hostnamed");
    let sock_srv = sock.clone();
    let handle = thread::spawn(move || {
        let mut state = HostnameState::new("elysian-l1", "Elysian L1", ChassisKind::Vm)
            .expect("hostname state");
        serve_hostnamed_listener(&listener, &mut state, Some(6)).expect("serve hostnamed");
        let _ = fs::remove_file(&sock_srv);
    });

    assert_eq!(send_ipc(&sock, "PING"), "PONG");
    assert_eq!(
        send_ipc(&sock, "GET"),
        "OK static=elysian-l1 transient=elysian-l1 pretty=Elysian L1 chassis=vm"
    );
    assert_eq!(send_ipc(&sock, "SET-STATIC -bad"), "ERR invalid hostname");
    assert_eq!(send_ipc(&sock, "SET-STATIC node-2"), "OK");
    assert_eq!(send_ipc(&sock, "SET-PRETTY NodeTwo"), "OK");
    let oversized = "X".repeat(MAX_IPC_LINE_BYTES + 16);
    assert_eq!(send_ipc(&sock, &oversized), "ERR line too long");

    handle.join().expect("join hostnamed");
}

#[cfg(unix)]
#[test]
fn timedated_unix_ipc_roundtrip() {
    let dir = TempDir::new("timedated");
    let sock = dir.path().join("timedated.sock");
    let listener = bind_safe_unix_listener(&sock).expect("bind timedated");
    let sock_srv = sock.clone();
    let handle = thread::spawn(move || {
        let mut state = TimedateState::new("UTC", true, false).expect("timedate state");
        serve_timedated_listener(&listener, &mut state, Some(6)).expect("serve timedated");
        let _ = fs::remove_file(&sock_srv);
    });

    assert_eq!(send_ipc(&sock, "PING"), "PONG");
    assert_eq!(
        send_ipc(&sock, "GET"),
        "OK timezone=UTC ntp=true rtc_local=false"
    );
    assert_eq!(
        send_ipc(&sock, "SET-TIMEZONE ../UTC"),
        "ERR invalid timezone"
    );
    assert_eq!(send_ipc(&sock, "SET-TIMEZONE America/Denver"), "OK");
    assert_eq!(send_ipc(&sock, "SET-NTP false"), "OK");
    assert_eq!(
        send_ipc(&sock, "GET"),
        "OK timezone=America/Denver ntp=false rtc_local=false"
    );

    handle.join().expect("join timedated");
}

#[test]
fn resolved_udp_dns_answers_and_errors() {
    let server = UdpSocket::bind("127.0.0.1:0").expect("bind dns server");
    let addr = server.local_addr().expect("local addr");
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind dns client");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");

    let handle = thread::spawn(move || {
        let mut cache = DnsCache::new();
        cache
            .insert("api.elyos.local", "10.20.30.40", 0, 60_000)
            .expect("insert v4");
        cache
            .insert("v6.elyos.local", "2001:db8::1", 0, 60_000)
            .expect("insert v6");
        cache
            .insert("expired.elyos.local", "1.2.3.4", 0, 0)
            .expect("insert expired");
        serve_resolved_udp(&server, &mut cache, Some(7)).expect("serve dns udp");
    });

    let mut recv_buf = [0u8; MAX_DNS_PACKET_BYTES];
    let mut query = |pkt: &[u8]| -> Vec<u8> {
        client.send_to(pkt, addr).expect("send dns query");
        let (n, _) = client.recv_from(&mut recv_buf).expect("recv dns reply");
        recv_buf[..n].to_vec()
    };

    let q_a = encode_dns_query(0x1234, "api.elyos.local", DNS_TYPE_A, DNS_CLASS_IN);
    let r_a = query(&q_a);
    assert_eq!(&r_a[0..2], &0x1234u16.to_be_bytes());
    assert_eq!(r_a[3] & 0x0F, DNS_RCODE_OK);
    assert_eq!(u16::from_be_bytes([r_a[6], r_a[7]]), 1);
    assert_eq!(&r_a[r_a.len() - 4..], &[10, 20, 30, 40]);

    let q_aaaa = encode_dns_query(0x1235, "v6.elyos.local", DNS_TYPE_AAAA, DNS_CLASS_IN);
    let r_aaaa = query(&q_aaaa);
    assert_eq!(r_aaaa[3] & 0x0F, DNS_RCODE_OK);
    assert_eq!(u16::from_be_bytes([r_aaaa[6], r_aaaa[7]]), 1);
    assert_eq!(r_aaaa[r_aaaa.len() - 1], 1);

    let q_nodata = encode_dns_query(0x1236, "api.elyos.local", DNS_TYPE_AAAA, DNS_CLASS_IN);
    let r_nodata = query(&q_nodata);
    assert_eq!(r_nodata[3] & 0x0F, DNS_RCODE_OK);
    assert_eq!(u16::from_be_bytes([r_nodata[6], r_nodata[7]]), 0);

    let q_nx = encode_dns_query(0x1237, "missing.elyos.local", DNS_TYPE_A, DNS_CLASS_IN);
    let r_nx = query(&q_nx);
    assert_eq!(r_nx[3] & 0x0F, DNS_RCODE_NXDOMAIN);

    let q_exp = encode_dns_query(0x1238, "expired.elyos.local", DNS_TYPE_A, DNS_CLASS_IN);
    let r_exp = query(&q_exp);
    assert_eq!(r_exp[3] & 0x0F, DNS_RCODE_NXDOMAIN);

    let q_notimp = encode_dns_query(0x1239, "api.elyos.local", 15, DNS_CLASS_IN);
    let r_notimp = query(&q_notimp);
    assert_eq!(r_notimp[3] & 0x0F, DNS_RCODE_NOT_IMPLEMENTED);

    let r_formerr = query(&[0xAB, 0xCD, 0x01]);
    assert_eq!(&r_formerr[0..2], &[0xAB, 0xCD]);
    assert_eq!(r_formerr[3] & 0x0F, DNS_RCODE_FORMAT_ERROR);

    handle.join().expect("join dns server");
}

#[cfg(unix)]
#[test]
fn resolved_unix_ipc_roundtrip() {
    let dir = TempDir::new("resolved-ipc");
    let sock = dir.path().join("resolved.sock");
    let listener = bind_safe_unix_listener(&sock).expect("bind resolved ipc");
    let sock_srv = sock.clone();
    let handle = thread::spawn(move || {
        let mut cache = DnsCache::new();
        serve_resolved_unix(&listener, &mut cache, Some(5)).expect("serve resolved ipc");
        let _ = fs::remove_file(&sock_srv);
    });

    assert_eq!(send_ipc(&sock, "PING"), "PONG");
    assert_eq!(
        send_ipc(&sock, "INSERT db.elyos.local 10.0.0.5 60000"),
        "OK"
    );
    assert_eq!(send_ipc(&sock, "QUERY db.elyos.local"), "OK 10.0.0.5");
    assert_eq!(send_ipc(&sock, "STATS"), "OK entries=1");
    assert_eq!(send_ipc(&sock, "EVICT"), "OK entries=1");

    handle.join().expect("join resolved ipc");
}

#[cfg(unix)]
#[test]
fn unix_socket_validation_rejects_long_and_symlink_paths() {
    let long_path = PathBuf::from(format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH_BYTES + 1)));
    assert!(validate_unix_socket_path(&long_path).is_err());

    let dir = TempDir::new("sock-val");
    let link = dir.path().join("bad.sock");
    unix_symlink(dir.path().join("target"), &link).expect("create symlink");
    assert!(validate_unix_socket_path(&link).is_err());
}
