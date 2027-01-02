//! End-to-end integration tests for `elysian-journald` wire parsers, CRC-32
//! append-only segment persistence, query IPC, and socket hardening.

use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use elysian_journald::storage::{
    DaemonConfig, JournalDaemonHandle, QueryFormat, SegmentStore, decode_segment_records,
    encode_segment_record, execute_query, parse_native_datagram, parse_query_request,
    parse_syslog_datagram, prepare_unix_socket,
};
use elysian_journald::{JournalRing, Priority};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create private temp dir");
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

fn send_query(sock_path: &Path, request: &str) -> String {
    let mut stream = UnixStream::connect(sock_path).expect("connect query socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("set write timeout");
    stream
        .write_all(request.as_bytes())
        .expect("write query request");
    stream.write_all(b"\n").expect("write newline");
    stream.flush().expect("flush query request");
    let mut out = String::new();
    stream
        .read_to_string(&mut out)
        .expect("read query response");
    out
}

fn wait_for_entries(handle: &JournalDaemonHandle, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if handle.stats().active_entries >= expected {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "timed out waiting for {expected} entries, got {:?}",
        handle.stats()
    );
}

#[test]
fn native_text_and_binary_length_prefixed_parsing() {
    let text = b"MESSAGE=hello world\nPRIORITY=4\n_SYSTEMD_UNIT=sshd.service\nCODE_LINE=77\n";
    let parsed = parse_native_datagram(text).expect("parse text native datagram");
    assert_eq!(parsed.priority, Priority::Warning);
    assert_eq!(parsed.unit, "sshd.service");
    assert_eq!(parsed.message, "hello world");
    assert_eq!(
        parsed.fields,
        vec![("CODE_LINE".to_string(), "77".to_string())]
    );

    let mut bin = Vec::new();
    let msg = b"line1\nline2=val";
    bin.extend_from_slice(b"MESSAGE\n");
    bin.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    bin.extend_from_slice(msg);
    bin.extend_from_slice(b"\nSYSLOG_IDENTIFIER=appd\nPRIORITY=3\n");
    let parsed_bin = parse_native_datagram(&bin).expect("parse binary native datagram");
    assert_eq!(parsed_bin.priority, Priority::Error);
    assert_eq!(parsed_bin.unit, "appd");
    assert_eq!(parsed_bin.message, "line1line2=val");

    let mut truncated = Vec::new();
    truncated.extend_from_slice(b"MESSAGE\n");
    truncated.extend_from_slice(&100u64.to_le_bytes());
    truncated.extend_from_slice(b"short");
    assert!(parse_native_datagram(&truncated).is_err());
    assert!(parse_native_datagram(b"lower=bad\n").is_err());
    assert!(parse_native_datagram(b"").is_err());
}

#[test]
fn syslog_rfc3164_parsing_and_validation() {
    let raw = b"<34>Jan  2 03:04:05 sshd[4242]: Accepted publickey\r\n";
    let parsed = parse_syslog_datagram(raw).expect("parse rfc3164 syslog");
    assert_eq!(parsed.priority, Priority::Critical);
    assert_eq!(parsed.unit, "sshd");
    assert_eq!(parsed.message, "Accepted publickey");
    assert!(
        parsed
            .fields
            .contains(&("SYSLOG_FACILITY".to_string(), "4".to_string()))
    );
    assert!(
        parsed
            .fields
            .contains(&("SYSLOG_PID".to_string(), "4242".to_string()))
    );

    let plain = b"<14>kernel: link up";
    let parsed_plain = parse_syslog_datagram(plain).expect("parse short syslog");
    assert_eq!(parsed_plain.priority, Priority::Info);
    assert_eq!(parsed_plain.unit, "kernel");
    assert_eq!(parsed_plain.message, "link up");

    assert!(parse_syslog_datagram(b"<999>bad pri").is_err());
    assert!(parse_syslog_datagram(b"<abc>bad pri").is_err());
    assert!(parse_syslog_datagram(b"<12unterminated").is_err());
}

#[test]
fn segment_store_rotation_reload_and_corrupt_tail_recovery() {
    let td = TempDir::new("ej-seg");
    let store_dir = td.path().join("store");
    let mut ring = JournalRing::new(64, 64 * 1024, 4).expect("create ring");
    let mut store = SegmentStore::open(store_dir.clone(), 220, 4).expect("open store");

    for i in 0..8u64 {
        let msg = format!("persisted entry number {i} with padding payload");
        ring.append(1_000 + i, Priority::Info, "worker.service", &msg, &[])
            .expect("append ring");
        let entry = ring.latest_entry().expect("latest entry");
        store.append(entry).expect("persist entry");
    }
    assert!(store.segment_count() >= 1);

    let active_file = store_dir.join("active.seg");
    if active_file.exists() {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&active_file)
            .expect("open active.seg");
        f.write_all(b"EJ01\x10\x00\x00\x00corrupt")
            .expect("append corrupt tail");
    }

    let reopened = SegmentStore::open(store_dir, 220, 4).expect("reopen store");
    let mut reloaded_ring = JournalRing::new(64, 64 * 1024, 4).expect("create reload ring");
    let skipped = reopened
        .load_into(&mut reloaded_ring)
        .expect("reload store");
    assert!(reloaded_ring.next_seq() > 1);
    let q = parse_query_request("unit=worker.service&format=json").expect("parse query");
    let out = execute_query(&reloaded_ring, &q);
    assert!(out.contains("persisted entry number 7"));
    if active_file.exists() {
        assert_eq!(skipped, 1);
    }

    let entry = reloaded_ring.latest_entry().expect("latest entry").clone();
    let mut raw = encode_segment_record(&entry).expect("encode record");
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    let (decoded, bad) = decode_segment_records(&raw);
    assert!(decoded.is_empty());
    assert_eq!(bad, 1);
}

#[test]
fn socket_hardening_rejects_symlink_and_regular_file() {
    let td = TempDir::new("ej-sec");
    let target = td.path().join("victim");
    fs::write(&target, b"keep").expect("write victim");
    assert!(prepare_unix_socket(&target).is_err());
    assert_eq!(fs::read(&target).expect("victim intact"), b"keep");

    let link = td.path().join("link.sock");
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");
    assert!(prepare_unix_socket(&link).is_err());
    assert_eq!(fs::read(&target).expect("victim untouched"), b"keep");
}

#[test]
fn query_parser_supports_json_and_kv_and_rejects_unknown_fields() {
    let q_json = parse_query_request(
        r#"{"unit":"sshd.service","priority":"warning","since_seq":5,"limit":2,"grep":"auth","reverse":true,"format":"json"}"#,
    )
    .expect("parse json query");
    assert_eq!(q_json.unit.as_deref(), Some("sshd.service"));
    assert_eq!(q_json.priority, Priority::Warning);
    assert_eq!(q_json.since_seq, 5);
    assert_eq!(q_json.limit, 2);
    assert_eq!(q_json.grep.as_deref(), Some("auth"));
    assert!(q_json.reverse);
    assert_eq!(q_json.format, QueryFormat::Json);

    let q_kv = parse_query_request("unit=appd priority=3 limit=5 reverse=1 format=short")
        .expect("parse kv query");
    assert_eq!(q_kv.priority, Priority::Error);
    assert_eq!(q_kv.limit, 5);
    assert!(q_kv.reverse);
    assert_eq!(q_kv.format, QueryFormat::Short);

    assert!(parse_query_request("unknown=1").is_err());
    assert!(parse_query_request(r#"{"bogus":true}"#).is_err());
    assert!(parse_query_request(r#"{"limit":1} trailing"#).is_err());
}

#[test]
fn end_to_end_daemon_ingest_query_and_restart_persistence() {
    let td = TempDir::new("ej-e2e");
    let journal_sock = td.path().join("journal.sock");
    let syslog_sock = td.path().join("dev-log");
    let query_sock = td.path().join("query.sock");
    let storage_dir = td.path().join("segments");

    let cfg = DaemonConfig {
        journal_socket: Some(journal_sock.clone()),
        syslog_socket: Some(syslog_sock.clone()),
        query_socket: Some(query_sock.clone()),
        storage_dir: Some(storage_dir.clone()),
        max_entries: 64,
        max_bytes: 64 * 1024,
        max_segments: 4,
        max_segment_bytes: 4_096,
        io_timeout: Duration::from_secs(2),
    };

    let daemon = JournalDaemonHandle::spawn(cfg.clone()).expect("spawn daemon");
    let client = UnixDatagram::unbound().expect("unbound datagram");
    client
        .send_to(
            b"MESSAGE=daemon boot ok\nPRIORITY=6\n_SYSTEMD_UNIT=init.service\n",
            &journal_sock,
        )
        .expect("send native text");
    client
        .send_to(b"<27>Jan  2 03:04:05 netd[99]: link flap", &syslog_sock)
        .expect("send syslog");
    client
        .send_to(b"bad_key=nope\n", &journal_sock)
        .expect("send invalid native");

    wait_for_entries(&daemon, 2);
    let json_resp = send_query(
        &query_sock,
        r#"{"priority":"err","reverse":true,"format":"json"}"#,
    );
    assert!(json_resp.contains("\"unit\":\"netd\""));
    assert!(json_resp.contains("\"message\":\"link flap\""));
    assert!(!json_resp.contains("daemon boot ok"));

    let short_resp = send_query(&query_sock, "unit=init.service&grep=boot&format=short");
    assert!(short_resp.contains("info init.service: daemon boot ok"));

    let err_resp = send_query(&query_sock, "badparam=1");
    assert!(err_resp.starts_with("ERROR "));

    let stats = daemon.join();
    assert_eq!(stats.native_ingested, 1);
    assert_eq!(stats.syslog_ingested, 1);
    assert_eq!(stats.rejected_datagrams, 1);
    assert_eq!(stats.queries_served, 2);
    assert!(!journal_sock.exists());
    assert!(!query_sock.exists());

    let restarted = JournalDaemonHandle::spawn(cfg).expect("restart daemon");
    let reloaded = send_query(&query_sock, "since_seq=0&limit=10&format=json");
    assert!(reloaded.contains("daemon boot ok"));
    assert!(reloaded.contains("link flap"));
    let stats2 = restarted.join();
    assert_eq!(stats2.reloaded_skipped, 0);
    assert_eq!(stats2.next_seq, 3);
}
