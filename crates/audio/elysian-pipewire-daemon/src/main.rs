//! Live clean-room PipeWire/WirePlumber daemon binary (`DAB-3462`, Milestone M54.3).
//!
//! Serves validated `protocol-native` control frames on a hardened Unix domain
//! socket backed by [`elysian_pipewire_daemon::PipeWireTransport`] and
//! [`elysian_pipewire_daemon::DaemonSession`].

#![forbid(unsafe_code)]

mod protocol;

use std::env;
use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use elysian_pipewire_daemon::{
    ClientId, DEFAULT_LOW_LATENCY_RATE_HZ, DEFAULT_RUNTIME_DIR, DaemonSession,
    LOW_LATENCY_MAX_FRAMES, PW_SOCKET_NAME, PipeWireTransport, WirePlumberRule,
    validate_control_frame,
};
use elysian_pipewire_graph::{EdgeDesc, NodeDesc, NodeKind, is_supported_graph_rate};
use elysian_pipewire_proto::header::{MAX_MSG_BYTES, PW_HEADER_BYTES, decode_header};

use crate::protocol::ProtocolState;

const DEFAULT_RING_CAPACITY_FRAMES: usize = 1024;
const DEFAULT_MAX_CLIENTS: usize = 32;
const DEFAULT_RULE_PRIORITY: u8 = 100;
const SOCKET_DIR_MODE: u32 = 0o750;
const SOCKET_FILE_MODE: u32 = 0o660;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_FRAME_BYTES: usize = PW_HEADER_BYTES + (MAX_MSG_BYTES as usize);

#[derive(Clone, Debug, PartialEq, Eq)]
struct DaemonConfig {
    runtime_dir: String,
    socket_name: String,
    sample_rate_hz: u32,
    quantum_frames: u32,
    ring_capacity_frames: usize,
    max_clients: usize,
    check_config: bool,
    max_accepts: Option<u64>,
}

impl DaemonConfig {
    fn from_env_and_args<I>(
        env_lookup: impl Fn(&str) -> Option<String>,
        args: I,
    ) -> Result<Self, String>
    where
        I: IntoIterator<Item = String>,
    {
        let mut cfg = Self {
            runtime_dir: env_lookup("ELYSIAN_PW_RUNTIME_DIR")
                .unwrap_or_else(|| DEFAULT_RUNTIME_DIR.to_owned()),
            socket_name: env_lookup("ELYSIAN_PW_SOCKET_NAME")
                .unwrap_or_else(|| PW_SOCKET_NAME.to_owned()),
            sample_rate_hz: parse_env_u32(
                &env_lookup,
                "ELYSIAN_PW_SAMPLE_RATE_HZ",
                DEFAULT_LOW_LATENCY_RATE_HZ,
            )?,
            quantum_frames: parse_env_u32(
                &env_lookup,
                "ELYSIAN_PW_QUANTUM_FRAMES",
                LOW_LATENCY_MAX_FRAMES,
            )?,
            ring_capacity_frames: parse_env_usize(
                &env_lookup,
                "ELYSIAN_PW_RING_CAPACITY_FRAMES",
                DEFAULT_RING_CAPACITY_FRAMES,
            )?,
            max_clients: parse_env_usize(
                &env_lookup,
                "ELYSIAN_PW_MAX_CLIENTS",
                DEFAULT_MAX_CLIENTS,
            )?,
            check_config: false,
            max_accepts: None,
        };

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--runtime-dir" => {
                    cfg.runtime_dir = iter
                        .next()
                        .ok_or_else(|| "missing value for --runtime-dir".to_owned())?;
                }
                "--socket-name" => {
                    cfg.socket_name = iter
                        .next()
                        .ok_or_else(|| "missing value for --socket-name".to_owned())?;
                }
                "--sample-rate-hz" => {
                    let v = iter
                        .next()
                        .ok_or_else(|| "missing value for --sample-rate-hz".to_owned())?;
                    cfg.sample_rate_hz = v
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --sample-rate-hz: {v}"))?;
                }
                "--quantum-frames" => {
                    let v = iter
                        .next()
                        .ok_or_else(|| "missing value for --quantum-frames".to_owned())?;
                    cfg.quantum_frames = v
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --quantum-frames: {v}"))?;
                }
                "--ring-capacity-frames" => {
                    let v = iter
                        .next()
                        .ok_or_else(|| "missing value for --ring-capacity-frames".to_owned())?;
                    cfg.ring_capacity_frames = v
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --ring-capacity-frames: {v}"))?;
                }
                "--max-clients" => {
                    let v = iter
                        .next()
                        .ok_or_else(|| "missing value for --max-clients".to_owned())?;
                    cfg.max_clients = v
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --max-clients: {v}"))?;
                }
                "--max-accepts" => {
                    let v = iter
                        .next()
                        .ok_or_else(|| "missing value for --max-accepts".to_owned())?;
                    let n = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --max-accepts: {v}"))?;
                    if n == 0 {
                        return Err("--max-accepts must be >= 1".to_owned());
                    }
                    cfg.max_accepts = Some(n);
                }
                "--check-config" => {
                    cfg.check_config = true;
                }
                "--help" | "-h" => {
                    return Err(
                        "usage: elysian-pipewire-daemon [--runtime-dir DIR] [--socket-name NAME] [--sample-rate-hz HZ] [--quantum-frames N] [--ring-capacity-frames N] [--max-clients N] [--max-accepts N] [--check-config]".to_owned(),
                    );
                }
                other => {
                    return Err(format!("unknown argument: {other}"));
                }
            }
        }
        Ok(cfg)
    }
}

fn parse_env_u32(
    env_lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: u32,
) -> Result<u32, String> {
    match env_lookup(key) {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| format!("invalid {key}: {raw}")),
        None => Ok(default),
    }
}

fn parse_env_usize(
    env_lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: usize,
) -> Result<usize, String> {
    match env_lookup(key) {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid {key}: {raw}")),
        None => Ok(default),
    }
}

fn validate_secure_dir(path: &Path, label: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat {label} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{label} must not be a symlink: {}", path.display()));
    }
    if !meta.is_dir() {
        return Err(format!("{label} is not a directory: {}", path.display()));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o007) != 0 {
        return Err(format!(
            "{label} must not be world-accessible (mode={mode:04o}): {}",
            path.display()
        ));
    }
    Ok(())
}

fn ensure_runtime_dir(runtime_dir: &str) -> Result<(), String> {
    let path = Path::new(runtime_dir);
    match fs::symlink_metadata(path) {
        Ok(_) => validate_secure_dir(path, "runtime directory"),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(SOCKET_DIR_MODE)
                .create(path)
                .map_err(|err| format!("failed to create runtime dir {runtime_dir}: {err}"))?;
            validate_secure_dir(path, "runtime directory")
        }
        Err(e) => Err(format!("failed to stat runtime dir {runtime_dir}: {e}")),
    }
}

fn bind_unix_socket(socket_path: &str) -> Result<UnixListener, String> {
    let path = Path::new(socket_path);
    let parent = path
        .parent()
        .ok_or_else(|| format!("socket path has no parent directory: {socket_path}"))?;
    validate_secure_dir(parent, "socket parent directory")?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("socket path must not be a symlink: {socket_path}"));
            }
            if meta.is_dir() {
                return Err(format!("socket path is a directory: {socket_path}"));
            }
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "socket path exists and is not a unix socket: {socket_path}"
                ));
            }
            fs::remove_file(path)
                .map_err(|e| format!("failed to remove stale socket {socket_path}: {e}"))?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to stat socket {socket_path}: {e}")),
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| format!("failed to bind socket {socket_path}: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_FILE_MODE))
        .map_err(|e| format!("failed to set permissions on {socket_path}: {e}"))?;
    Ok(listener)
}

struct ClientSlotGuard {
    transport: Arc<Mutex<PipeWireTransport>>,
    client_id: ClientId,
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        let mut tr = self.transport.lock().unwrap_or_else(|p| p.into_inner());
        let _ = tr.disconnect_client(self.client_id);
    }
}

struct WorkerSlotGuard(Arc<AtomicUsize>);

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn build_default_graph(sample_rate_hz: u32, quantum_frames: u32) -> (Vec<NodeDesc>, Vec<EdgeDesc>) {
    let nodes = vec![
        NodeDesc {
            id: 1,
            kind: NodeKind::HdaSource,
            sample_rate_hz,
            channels: 2,
            latency_frames: quantum_frames,
        },
        NodeDesc {
            id: 2,
            kind: NodeKind::Mixer,
            sample_rate_hz,
            channels: 2,
            latency_frames: quantum_frames,
        },
        NodeDesc {
            id: 3,
            kind: NodeKind::HdaSink,
            sample_rate_hz,
            channels: 2,
            latency_frames: quantum_frames,
        },
    ];
    let edges = vec![EdgeDesc { src: 1, dst: 2 }, EdgeDesc { src: 2, dst: 3 }];
    (nodes, edges)
}

fn handle_client_stream(
    stream: &mut UnixStream,
    transport: &Arc<Mutex<PipeWireTransport>>,
    session: &DaemonSession,
    io_timeout: Duration,
) -> Result<u64, String> {
    stream
        .set_read_timeout(Some(io_timeout))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(io_timeout))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let client_id = {
        let mut tr = transport.lock().unwrap_or_else(|p| p.into_inner());
        tr.connect_client()
            .map_err(|e| format!("client rejected: {e:?}"))?
    };
    let _slot_guard = ClientSlotGuard {
        transport: Arc::clone(transport),
        client_id,
    };

    let mut proto = ProtocolState::new(client_id, session.quantum_ns());
    let mut frames_handled = 0u64;
    let mut hdr_buf = [0u8; PW_HEADER_BYTES];
    // Reuse a single bounded frame buffer across messages to avoid double allocations.
    let mut frame = Vec::new();

    loop {
        match stream.read_exact(&mut hdr_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("header read failed: {e}")),
        }
        let hdr = decode_header(&hdr_buf).map_err(|e| format!("invalid header: {e:?}"))?;
        if hdr.n_fds != 0 {
            return Err(format!(
                "attached file descriptors are not supported (n_fds={})",
                hdr.n_fds
            ));
        }
        let payload_len = hdr.size as usize;
        let frame_len = PW_HEADER_BYTES
            .checked_add(payload_len)
            .ok_or_else(|| "frame length overflow".to_owned())?;
        if frame_len > MAX_FRAME_BYTES {
            return Err(format!("frame exceeds maximum size: {frame_len}"));
        }
        frame.resize(frame_len, 0);
        frame[..PW_HEADER_BYTES].copy_from_slice(&hdr_buf);
        if payload_len > 0 {
            stream
                .read_exact(&mut frame[PW_HEADER_BYTES..frame_len])
                .map_err(|e| format!("payload read failed: {e}"))?;
        }
        let validated = validate_control_frame(&frame[..frame_len])
            .map_err(|e| format!("invalid frame: {e:?}"))?;
        if frames_handled == 0 {
            let mut tr = transport.lock().unwrap_or_else(|p| p.into_inner());
            tr.begin_stream(client_id)
                .map_err(|e| format!("begin_stream failed: {e:?}"))?;
        }
        let replies = proto.handle_frame(
            validated,
            &frame[PW_HEADER_BYTES..frame_len],
            session.active_graph(),
        )?;
        for reply in replies {
            stream
                .write_all(&reply)
                .map_err(|e| format!("reply write failed: {e}"))?;
        }
        frames_handled = frames_handled.saturating_add(1);
    }
    let _ = session.status();
    Ok(frames_handled)
}

fn reap_finished_workers(workers: &mut Vec<JoinHandle<()>>) {
    let mut i = 0;
    while i < workers.len() {
        if workers[i].is_finished() {
            let handle = workers.swap_remove(i);
            let _ = handle.join();
        } else {
            i += 1;
        }
    }
}

fn serve_listener(
    listener: UnixListener,
    transport: Arc<Mutex<PipeWireTransport>>,
    session: Arc<DaemonSession>,
    max_clients: usize,
    max_accepts: Option<u64>,
    io_timeout: Duration,
) -> Result<(), String> {
    let active_workers = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut accepted = 0u64;

    for incoming in listener.incoming() {
        reap_finished_workers(&mut workers);
        match incoming {
            Ok(mut stream) => {
                let prev = active_workers.fetch_add(1, Ordering::AcqRel);
                let worker_guard = WorkerSlotGuard(Arc::clone(&active_workers));
                if prev >= max_clients {
                    eprintln!("elysian-pipewire-daemon: client limit reached ({max_clients})");
                    drop(worker_guard);
                    drop(stream);
                } else {
                    let tr = Arc::clone(&transport);
                    let sess = Arc::clone(&session);
                    match thread::Builder::new()
                        .name("pw-client".to_owned())
                        .spawn(move || {
                            let _guard = worker_guard;
                            if let Err(err) =
                                handle_client_stream(&mut stream, &tr, &sess, io_timeout)
                            {
                                eprintln!("elysian-pipewire-daemon: client error: {err}");
                            }
                        }) {
                        Ok(handle) => workers.push(handle),
                        Err(err) => {
                            eprintln!("elysian-pipewire-daemon: failed to spawn worker: {err}");
                        }
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                session.fault();
                for handle in workers {
                    let _ = handle.join();
                }
                return Err(format!("accept failed: {err}"));
            }
        }
        accepted = accepted.saturating_add(1);
        if max_accepts.is_some_and(|limit| accepted >= limit) {
            break;
        }
    }

    for handle in workers {
        let _ = handle.join();
    }
    Ok(())
}

fn run_daemon(cfg: &DaemonConfig) -> Result<(), String> {
    let rule = WirePlumberRule {
        priority: DEFAULT_RULE_PRIORITY,
        target_rate_hz: cfg.sample_rate_hz,
        quantum_frames: cfg.quantum_frames,
        auto_connect: true,
    };
    let mut session =
        DaemonSession::new(rule).map_err(|e| format!("invalid session config: {e:?}"))?;
    let transport = PipeWireTransport::new(
        &cfg.runtime_dir,
        &cfg.socket_name,
        cfg.ring_capacity_frames,
        cfg.max_clients,
    )
    .map_err(|e| format!("invalid transport config: {e:?}"))?;

    if cfg.check_config {
        println!(
            "elysian-pipewire-daemon: CONFIG_OK socket={} rate_hz={} quantum_frames={} quantum_ns={} ring_capacity={} max_clients={}",
            transport.socket_path(),
            cfg.sample_rate_hz,
            cfg.quantum_frames,
            session.quantum_ns(),
            cfg.ring_capacity_frames,
            cfg.max_clients
        );
        return Ok(());
    }

    if is_supported_graph_rate(cfg.sample_rate_hz) {
        let (nodes, edges) = build_default_graph(cfg.sample_rate_hz, cfg.quantum_frames);
        session
            .commit_graph(&nodes, &edges)
            .map_err(|e| format!("failed to commit default audio graph: {e:?}"))?;
    }

    let socket_path = transport.socket_path().to_owned();
    ensure_runtime_dir(&cfg.runtime_dir)?;
    let listener = bind_unix_socket(&socket_path)?;
    let serve_res = serve_listener(
        listener,
        Arc::new(Mutex::new(transport)),
        Arc::new(session),
        cfg.max_clients,
        cfg.max_accepts,
        CLIENT_IO_TIMEOUT,
    );
    let _ = fs::remove_file(&socket_path);
    serve_res
}

fn main() -> ExitCode {
    let cfg = match DaemonConfig::from_env_and_args(|k| env::var(k).ok(), env::args().skip(1)) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("elysian-pipewire-daemon: {msg}");
            return ExitCode::from(2);
        }
    };
    match run_daemon(&cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("elysian-pipewire-daemon: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::time::SystemTime;

    use elysian_pipewire_proto::header::{PwHeader, encode_header};
    use elysian_pipewire_proto::pod::{SpaPod, decode_pod};

    use crate::protocol::{
        CORE_EVENT_DONE, CORE_EVENT_ERROR, CORE_EVENT_INFO, CORE_EVENT_PING, CORE_EVENT_REMOVE_ID,
        CORE_METHOD_DESTROY, CORE_METHOD_GET_REGISTRY, CORE_METHOD_HELLO, CORE_METHOD_PING,
        CORE_METHOD_PONG, CORE_METHOD_SYNC, ERR_EPROTO, IFACE_NODE, NODE_EVENT_INFO,
        NODE_METHOD_ENUM_PARAMS, REGISTRY_EVENT_GLOBAL, REGISTRY_METHOD_BIND, encode_message,
    };

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = env::temp_dir().join(format!(
                "elysian-pw-test-{tag}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            DirBuilder::new()
                .recursive(true)
                .mode(SOCKET_DIR_MODE)
                .create(&path)
                .expect("create test dir");
            fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_DIR_MODE))
                .expect("chmod test dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn read_reply(stream: &mut UnixStream) -> (PwHeader, SpaPod) {
        let mut hdr_buf = [0u8; PW_HEADER_BYTES];
        stream.read_exact(&mut hdr_buf).expect("read reply header");
        let hdr = decode_header(&hdr_buf).expect("decode reply header");
        let mut payload = vec![0u8; hdr.size as usize];
        if hdr.size > 0 {
            stream.read_exact(&mut payload).expect("read reply payload");
        }
        let pod = decode_pod(&payload).expect("decode reply pod");
        (hdr, pod)
    }

    fn make_session_with_graph() -> DaemonSession {
        let rule = WirePlumberRule {
            priority: DEFAULT_RULE_PRIORITY,
            target_rate_hz: DEFAULT_LOW_LATENCY_RATE_HZ,
            quantum_frames: LOW_LATENCY_MAX_FRAMES,
            auto_connect: true,
        };
        let mut session = DaemonSession::new(rule).expect("session");
        let (nodes, edges) =
            build_default_graph(DEFAULT_LOW_LATENCY_RATE_HZ, LOW_LATENCY_MAX_FRAMES);
        session
            .commit_graph(&nodes, &edges)
            .expect("commit default graph");
        session
    }

    #[test]
    fn config_parses_env_and_cli_overrides() {
        let cfg = DaemonConfig::from_env_and_args(
            |k| match k {
                "ELYSIAN_PW_RUNTIME_DIR" => Some("/run/pw-env".to_owned()),
                "ELYSIAN_PW_SAMPLE_RATE_HZ" => Some("96000".to_owned()),
                _ => None,
            },
            [
                "--socket-name".to_owned(),
                "pipewire-1".to_owned(),
                "--quantum-frames".to_owned(),
                "32".to_owned(),
                "--check-config".to_owned(),
            ],
        )
        .expect("valid config");
        assert_eq!(cfg.runtime_dir, "/run/pw-env");
        assert_eq!(cfg.socket_name, "pipewire-1");
        assert_eq!(cfg.sample_rate_hz, 96_000);
        assert_eq!(cfg.quantum_frames, 32);
        assert!(cfg.check_config);
        assert!(run_daemon(&cfg).is_ok());

        let bad_quantum = DaemonConfig::from_env_and_args(
            |_| None,
            [
                "--quantum-frames".to_owned(),
                "16".to_owned(),
                "--check-config".to_owned(),
            ],
        )
        .expect("parses args");
        assert!(run_daemon(&bad_quantum).is_err());

        let bad_accepts =
            DaemonConfig::from_env_and_args(|_| None, ["--max-accepts".to_owned(), "0".to_owned()]);
        assert!(bad_accepts.is_err());
    }

    #[test]
    fn ensure_runtime_dir_and_bind_reject_symlinks_non_sockets_and_world_perms() {
        let dir = TestDir::new("bind");
        let real_subdir = dir.path().join("real");
        ensure_runtime_dir(real_subdir.to_str().unwrap()).expect("create secure dir");

        // World-accessible runtime dir rejected.
        let world_dir = dir.path().join("world");
        fs::create_dir(&world_dir).expect("mkdir world");
        fs::set_permissions(&world_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(ensure_runtime_dir(world_dir.to_str().unwrap()).is_err());
        assert!(bind_unix_socket(world_dir.join("pipewire-0").to_str().unwrap()).is_err());

        // Symlink runtime dir rejected.
        let link_dir = dir.path().join("linkdir");
        symlink(&real_subdir, &link_dir).expect("symlink dir");
        assert!(ensure_runtime_dir(link_dir.to_str().unwrap()).is_err());

        // Regular file at socket path rejected and preserved.
        let regular = real_subdir.join("regular");
        fs::write(&regular, b"keep-me").expect("write regular");
        assert!(bind_unix_socket(regular.to_str().unwrap()).is_err());
        assert_eq!(fs::read(&regular).expect("still present"), b"keep-me");

        // Symlink at socket path rejected and preserved.
        let sock_link = real_subdir.join("socklink");
        symlink(&regular, &sock_link).expect("symlink file");
        assert!(bind_unix_socket(sock_link.to_str().unwrap()).is_err());
        assert!(
            fs::symlink_metadata(&sock_link)
                .expect("link exists")
                .file_type()
                .is_symlink()
        );

        // Valid bind creates socket with mode 0o660 and replaces stale socket cleanly.
        let sock = real_subdir.join("pipewire-0");
        let listener = bind_unix_socket(sock.to_str().unwrap()).expect("bind socket");
        let mode = fs::symlink_metadata(&sock)
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, SOCKET_FILE_MODE);
        drop(listener);
        let listener2 = bind_unix_socket(sock.to_str().unwrap()).expect("rebind stale socket");
        drop(listener2);
        let _ = fs::remove_file(&sock);
    }

    #[test]
    fn client_stream_rejects_nfds_and_oversized_header() {
        let session = make_session_with_graph();
        let transport = Arc::new(Mutex::new(
            PipeWireTransport::new(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME, 128, 4).expect("transport"),
        ));
        let timeout = Duration::from_millis(250);

        // n_fds != 0 must fail closed immediately before reading any payload.
        let (mut fd_client, mut fd_server) = UnixStream::pair().expect("socketpair");
        let fd_hdr = encode_header(PwHeader {
            id: 0,
            opcode: CORE_METHOD_HELLO,
            size: 0,
            seq: 1,
            n_fds: 1,
        })
        .expect("encode");
        fd_client.write_all(&fd_hdr).expect("write fd hdr");
        fd_client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        assert!(handle_client_stream(&mut fd_server, &transport, &session, timeout).is_err());
        assert_eq!(
            transport.lock().unwrap().live_client_count(),
            0,
            "client slot must be released on n_fds rejection"
        );

        // Oversized payload header must fail closed and release client slot.
        let (mut bad_client, mut bad_server) = UnixStream::pair().expect("socketpair");
        let mut bad_hdr = [0u8; PW_HEADER_BYTES];
        bad_hdr[4..8].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        bad_client.write_all(&bad_hdr).expect("write bad hdr");
        bad_client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        assert!(handle_client_stream(&mut bad_server, &transport, &session, timeout).is_err());
        assert_eq!(transport.lock().unwrap().live_client_count(), 0);
    }

    #[test]
    fn protocol_dispatch_hello_registry_bind_node_ping_pong_sync_and_destroy() {
        let session = make_session_with_graph();
        let transport = Arc::new(Mutex::new(
            PipeWireTransport::new(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME, 128, 4).expect("transport"),
        ));
        let (mut client, mut server) = UnixStream::pair().expect("socketpair");
        let server_tr = Arc::clone(&transport);
        let worker = thread::spawn(move || {
            handle_client_stream(
                &mut server,
                &server_tr,
                &session,
                Duration::from_millis(500),
            )
        });

        // GetRegistry before Hello must return Core::Error (-EPROTO).
        let premature_reg = encode_message(
            0,
            CORE_METHOD_GET_REGISTRY,
            1,
            &SpaPod::Struct(vec![SpaPod::Int(3), SpaPod::Int(2)]),
        )
        .expect("encode");
        client.write_all(&premature_reg).expect("write");
        let (err_hdr, err_pod) = read_reply(&mut client);
        assert_eq!(err_hdr.id, 0);
        assert_eq!(err_hdr.opcode, CORE_EVENT_ERROR);
        assert!(matches!(
            err_pod,
            SpaPod::Struct(ref items) if matches!(items.get(2), Some(SpaPod::Int(c)) if *c == ERR_EPROTO)
        ));

        // Hello -> Core::Info.
        let hello = encode_message(
            0,
            CORE_METHOD_HELLO,
            2,
            &SpaPod::Struct(vec![SpaPod::Int(4)]),
        )
        .expect("encode hello");
        client.write_all(&hello).expect("write hello");
        let (info_hdr, info_pod) = read_reply(&mut client);
        assert_eq!(info_hdr.id, 0);
        assert_eq!(info_hdr.opcode, CORE_EVENT_INFO);
        assert!(matches!(info_pod, SpaPod::Struct(ref items) if items.len() == 7));

        // GetRegistry -> Core + Client + 3 nodes + (2 + 4 + 2) ports = 13 Registry::Global events.
        let get_reg = encode_message(
            0,
            CORE_METHOD_GET_REGISTRY,
            3,
            &SpaPod::Struct(vec![SpaPod::Int(3), SpaPod::Int(2)]),
        )
        .expect("encode get_registry");
        client.write_all(&get_reg).expect("write get_registry");

        let mut node_global_id = None;
        let mut globals = 0usize;
        for _ in 0..13 {
            let (ghdr, gpod) = read_reply(&mut client);
            assert_eq!(ghdr.id, 2);
            assert_eq!(ghdr.opcode, REGISTRY_EVENT_GLOBAL);
            if let SpaPod::Struct(items) = gpod
                && let (Some(SpaPod::Int(gid)), Some(SpaPod::String(iface))) =
                    (items.first(), items.get(2))
                && iface == IFACE_NODE
                && node_global_id.is_none()
            {
                node_global_id = Some(*gid);
            }
            globals += 1;
        }
        assert_eq!(globals, 13);
        let node_gid = node_global_id.expect("at least one live node global");

        // Bind node global to proxy id 10, then EnumParams -> Node::Info.
        let bind_node = encode_message(
            2,
            REGISTRY_METHOD_BIND,
            4,
            &SpaPod::Struct(vec![
                SpaPod::Int(node_gid),
                SpaPod::String(IFACE_NODE.to_owned()),
                SpaPod::Int(3),
                SpaPod::Int(10),
            ]),
        )
        .expect("encode bind");
        client.write_all(&bind_node).expect("write bind");

        let enum_params = encode_message(10, NODE_METHOD_ENUM_PARAMS, 5, &SpaPod::None)
            .expect("encode enum_params");
        client.write_all(&enum_params).expect("write enum_params");
        let (nhdr, npod) = read_reply(&mut client);
        assert_eq!(nhdr.id, 10);
        assert_eq!(nhdr.opcode, NODE_EVENT_INFO);
        assert!(matches!(npod, SpaPod::Struct(ref items) if items.len() == 6));

        // Ping -> Core::Ping, then Pong accepted silently.
        let ping = encode_message(
            0,
            CORE_METHOD_PING,
            6,
            &SpaPod::Struct(vec![SpaPod::Int(42), SpaPod::Int(99)]),
        )
        .expect("encode ping");
        client.write_all(&ping).expect("write ping");
        let (phdr, ppod) = read_reply(&mut client);
        assert_eq!(phdr.id, 0);
        assert_eq!(phdr.opcode, CORE_EVENT_PING);
        assert_eq!(ppod, SpaPod::Struct(vec![SpaPod::Int(42), SpaPod::Int(99)]));

        let pong = encode_message(
            0,
            CORE_METHOD_PONG,
            7,
            &SpaPod::Struct(vec![SpaPod::Int(42), SpaPod::Int(99)]),
        )
        .expect("encode pong");
        client.write_all(&pong).expect("write pong");

        // Destroy node proxy -> Core::RemoveId.
        let destroy = encode_message(
            0,
            CORE_METHOD_DESTROY,
            8,
            &SpaPod::Struct(vec![SpaPod::Int(10)]),
        )
        .expect("encode destroy");
        client.write_all(&destroy).expect("write destroy");
        let (dhdr, dpod) = read_reply(&mut client);
        assert_eq!(dhdr.id, 0);
        assert_eq!(dhdr.opcode, CORE_EVENT_REMOVE_ID);
        assert_eq!(dpod, SpaPod::Struct(vec![SpaPod::Int(10)]));

        // Sync -> Core::Done.
        let sync = encode_message(
            0,
            CORE_METHOD_SYNC,
            9,
            &SpaPod::Struct(vec![SpaPod::Int(0), SpaPod::Int(123)]),
        )
        .expect("encode sync");
        client.write_all(&sync).expect("write sync");
        let (shdr, spod) = read_reply(&mut client);
        assert_eq!(shdr.id, 0);
        assert_eq!(shdr.opcode, CORE_EVENT_DONE);
        assert_eq!(spod, SpaPod::Struct(vec![SpaPod::Int(0), SpaPod::Int(123)]));

        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        let handled = worker.join().expect("worker join").expect("worker ok");
        assert_eq!(handled, 9);
        assert_eq!(transport.lock().unwrap().live_client_count(), 0);
    }

    #[test]
    fn stalled_client_does_not_block_concurrent_hello_sync() {
        let dir = TestDir::new("concurrent");
        let sock_path = dir.path().join("pipewire-0");
        let listener = bind_unix_socket(sock_path.to_str().unwrap()).expect("bind socket");

        let session = Arc::new(make_session_with_graph());
        let transport = Arc::new(Mutex::new(
            PipeWireTransport::new(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME, 128, 4).expect("transport"),
        ));
        let server_tr = Arc::clone(&transport);
        let server_sess = Arc::clone(&session);
        let server = thread::spawn(move || {
            serve_listener(
                listener,
                server_tr,
                server_sess,
                4,
                Some(2),
                Duration::from_secs(5),
            )
        });

        // Client 1 connects and stalls without sending any bytes.
        let stalled = UnixStream::connect(&sock_path).expect("connect stalled client");

        // Client 2 must still complete Hello + Sync promptly before Client 1 times out.
        let mut fast = UnixStream::connect(&sock_path).expect("connect fast client");
        fast.set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout");
        let hello = encode_message(
            0,
            CORE_METHOD_HELLO,
            1,
            &SpaPod::Struct(vec![SpaPod::Int(4)]),
        )
        .expect("encode hello");
        fast.write_all(&hello).expect("write hello");
        let (ihdr, _) = read_reply(&mut fast);
        assert_eq!(ihdr.opcode, CORE_EVENT_INFO);

        let sync = encode_message(
            0,
            CORE_METHOD_SYNC,
            2,
            &SpaPod::Struct(vec![SpaPod::Int(0), SpaPod::Int(77)]),
        )
        .expect("encode sync");
        fast.write_all(&sync).expect("write sync");
        let (shdr, spod) = read_reply(&mut fast);
        assert_eq!(shdr.opcode, CORE_EVENT_DONE);
        assert_eq!(spod, SpaPod::Struct(vec![SpaPod::Int(0), SpaPod::Int(77)]));

        drop(fast);
        drop(stalled);
        server.join().expect("server join").expect("server ok");
        assert_eq!(transport.lock().unwrap().live_client_count(), 0);
        let _ = fs::remove_file(&sock_path);
    }
}
