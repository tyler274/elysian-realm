//! Live clean-room PipeWire/WirePlumber daemon binary (`DAB-3462`, Milestone M54.3).
//!
//! Serves validated `protocol-native` control frames on a hardened Unix domain
//! socket backed by [`elysian_pipewire_daemon::PipeWireTransport`] and
//! [`elysian_pipewire_daemon::DaemonSession`].

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;

use elysian_pipewire_daemon::{
    DEFAULT_LOW_LATENCY_RATE_HZ, DEFAULT_RUNTIME_DIR, DaemonSession, LOW_LATENCY_MAX_FRAMES,
    PW_SOCKET_NAME, PipeWireTransport, WirePlumberRule, validate_control_frame,
};
use elysian_pipewire_proto::header::{PW_HEADER_BYTES, PwHeader, decode_header, encode_header};

const DEFAULT_RING_CAPACITY_FRAMES: usize = 1024;
const DEFAULT_MAX_CLIENTS: usize = 32;
const DEFAULT_RULE_PRIORITY: u8 = 100;
const SOCKET_DIR_MODE: u32 = 0o750;
const SOCKET_FILE_MODE: u32 = 0o660;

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

fn ensure_runtime_dir(runtime_dir: &str) -> Result<(), String> {
    let path = Path::new(runtime_dir);
    if path.exists() {
        if !path.is_dir() {
            return Err(format!("runtime path is not a directory: {runtime_dir}"));
        }
        return Ok(());
    }
    DirBuilder::new()
        .recursive(true)
        .mode(SOCKET_DIR_MODE)
        .create(path)
        .map_err(|e| format!("failed to create runtime dir {runtime_dir}: {e}"))
}

fn bind_unix_socket(socket_path: &str) -> Result<UnixListener, String> {
    let path = Path::new(socket_path);
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(format!("socket path is a directory: {socket_path}"));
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

fn handle_client_stream(
    stream: &mut UnixStream,
    transport: &mut PipeWireTransport,
    session: &DaemonSession,
) -> Result<u64, String> {
    let client_id = transport
        .connect_client()
        .map_err(|e| format!("client rejected: {e:?}"))?;
    let mut frames_handled = 0u64;
    let res = (|| -> Result<(), String> {
        let mut hdr_buf = [0u8; PW_HEADER_BYTES];
        loop {
            match stream.read_exact(&mut hdr_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("header read failed: {e}")),
            }
            let hdr = decode_header(&hdr_buf).map_err(|e| format!("invalid header: {e:?}"))?;
            let payload_len = hdr.size as usize;
            let mut frame = Vec::with_capacity(PW_HEADER_BYTES + payload_len);
            frame.extend_from_slice(&hdr_buf);
            if payload_len > 0 {
                let mut payload = vec![0u8; payload_len];
                stream
                    .read_exact(&mut payload)
                    .map_err(|e| format!("payload read failed: {e}"))?;
                frame.extend_from_slice(&payload);
            }
            let validated =
                validate_control_frame(&frame).map_err(|e| format!("invalid frame: {e:?}"))?;
            if frames_handled == 0 {
                transport
                    .begin_stream(client_id)
                    .map_err(|e| format!("begin_stream failed: {e:?}"))?;
            }
            let ack = encode_header(PwHeader {
                id: validated.id,
                opcode: validated.opcode,
                size: 0,
                seq: validated.seq,
                n_fds: 0,
            })
            .map_err(|e| format!("ack encode failed: {e:?}"))?;
            stream
                .write_all(&ack)
                .map_err(|e| format!("ack write failed: {e}"))?;
            frames_handled = frames_handled.saturating_add(1);
        }
        let _ = session.status();
        Ok(())
    })();
    let _ = transport.disconnect_client(client_id);
    res.map(|()| frames_handled)
}

fn run_daemon(cfg: &DaemonConfig) -> Result<(), String> {
    let rule = WirePlumberRule {
        priority: DEFAULT_RULE_PRIORITY,
        target_rate_hz: cfg.sample_rate_hz,
        quantum_frames: cfg.quantum_frames,
        auto_connect: true,
    };
    let session = DaemonSession::new(rule).map_err(|e| format!("invalid session config: {e:?}"))?;
    let mut transport = PipeWireTransport::new(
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

    ensure_runtime_dir(&cfg.runtime_dir)?;
    let listener = bind_unix_socket(transport.socket_path())?;
    let mut accepted = 0u64;
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                if let Err(err) = handle_client_stream(&mut stream, &mut transport, &session) {
                    eprintln!("elysian-pipewire-daemon: client error: {err}");
                }
            }
            Err(err) => {
                session.fault();
                return Err(format!("accept failed: {err}"));
            }
        }
        accepted = accepted.saturating_add(1);
        if cfg.max_accepts.is_some_and(|limit| accepted >= limit) {
            break;
        }
    }
    let _ = fs::remove_file(transport.socket_path());
    Ok(())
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
    fn client_stream_acks_valid_frame_and_rejects_bad_header() {
        let rule = WirePlumberRule {
            priority: DEFAULT_RULE_PRIORITY,
            target_rate_hz: DEFAULT_LOW_LATENCY_RATE_HZ,
            quantum_frames: LOW_LATENCY_MAX_FRAMES,
            auto_connect: true,
        };
        let session = DaemonSession::new(rule).expect("session");
        let mut transport =
            PipeWireTransport::new(DEFAULT_RUNTIME_DIR, PW_SOCKET_NAME, 128, 4).expect("transport");

        let (mut client, mut server) = UnixStream::pair().expect("socketpair");
        let req = encode_header(PwHeader {
            id: 0,
            opcode: 1,
            size: 4,
            seq: 7,
            n_fds: 0,
        })
        .expect("encode");
        client.write_all(&req).expect("write hdr");
        client.write_all(&[1, 2, 3, 4]).expect("write payload");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");

        let handled = handle_client_stream(&mut server, &mut transport, &session).expect("ok");
        assert_eq!(handled, 1);
        assert_eq!(transport.live_client_count(), 0);

        let mut ack_buf = [0u8; PW_HEADER_BYTES];
        client.read_exact(&mut ack_buf).expect("read ack");
        let ack = decode_header(&ack_buf).expect("decode ack");
        assert_eq!(ack.id, 0);
        assert_eq!(ack.opcode, 1);
        assert_eq!(ack.size, 0);
        assert_eq!(ack.seq, 7);
        assert_eq!(ack.n_fds, 0);

        // Oversized payload header must fail closed and release client slot.
        let (mut bad_client, mut bad_server) = UnixStream::pair().expect("socketpair");
        let mut bad_hdr = [0u8; PW_HEADER_BYTES];
        bad_hdr[4..8].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        bad_client.write_all(&bad_hdr).expect("write bad hdr");
        bad_client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        assert!(handle_client_stream(&mut bad_server, &mut transport, &session).is_err());
        assert_eq!(transport.live_client_count(), 0);
    }
}
