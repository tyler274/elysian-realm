//! Pure-safe bounded Unix-socket IPC client for `elysian-systemd-cli` (`DAB-3662`).
//!
//! Routes live commands to peer daemons when their Unix sockets are present and
//! `--offline` is not set:
//! - `systemctl` -> `$ELYSIAN_SYSTEMD_CONTROL_SOCKET` (`/run/elysian-systemd/control.sock`)
//! - `journalctl` -> `$ELYSIAN_JOURNAL_QUERY_SOCKET` (`/run/systemd/journal/query.sock`)
//! - `loginctl` -> `$ELYSIAN_LOGIND_SOCKET` (`/run/elysian-systemd/logind.sock`)
//! - `systemd-notify` -> `$NOTIFY_SOCKET` (Unix datagram)
//!
//! Security errors (symlink target, non-socket target, invalid path, oversized
//! reply) fail closed. Only missing/refused sockets fall back gracefully to the
//! in-memory [`SystemState`] dispatcher.

use std::env;
use std::fmt;
use std::time::Duration;

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::net::{UnixDatagram, UnixStream};

use elysian_journald::Priority;
use elysian_systemd_client::notify::parse_notify_state;

use crate::cli::{
    CliOutput, CliTool, EXIT_FAILURE, EXIT_OK, EXIT_USAGE, MAX_JOURNAL_QUERY_LINES, SystemState,
    dispatch, json_escape,
};
use crate::validate_args;

/// Default Unix control socket path for `systemctl`.
pub const DEFAULT_SYSTEMD_CONTROL_SOCKET: &str = "/run/elysian-systemd/control.sock";

/// Default Unix query socket path for `journalctl`.
pub const DEFAULT_JOURNAL_QUERY_SOCKET: &str = "/run/systemd/journal/query.sock";

/// Default Unix control socket path for `loginctl`.
pub const DEFAULT_LOGIND_SOCKET: &str = "/run/elysian-systemd/logind.sock";

/// Maximum permitted Unix domain socket path length (`sizeof(sun_path) - 1`).
pub const MAX_UNIX_SUN_PATH_BYTES: usize = 107;

/// Maximum permitted IPC request or response frame size in bytes.
pub const MAX_IPC_FRAME_BYTES: usize = 65_536;

/// Default read/write timeout applied to IPC socket calls.
pub const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Socket and timeout configuration for [`dispatch_with_ipc`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcConfig {
    /// Unix stream socket for `systemctl` (`$ELYSIAN_SYSTEMD_CONTROL_SOCKET`).
    pub control_socket: String,
    /// Unix stream socket for `journalctl` (`$ELYSIAN_JOURNAL_QUERY_SOCKET`).
    pub journal_socket: String,
    /// Unix stream socket for `loginctl` (`$ELYSIAN_LOGIND_SOCKET`).
    pub logind_socket: String,
    /// Optional Unix datagram socket for `systemd-notify` (`$NOTIFY_SOCKET`).
    pub notify_socket: Option<String>,
    /// Bounded read/write timeout per IPC request.
    pub timeout: Duration,
    /// Force offline in-memory dispatch even if sockets exist.
    pub offline: bool,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            control_socket: DEFAULT_SYSTEMD_CONTROL_SOCKET.to_string(),
            journal_socket: DEFAULT_JOURNAL_QUERY_SOCKET.to_string(),
            logind_socket: DEFAULT_LOGIND_SOCKET.to_string(),
            notify_socket: None,
            timeout: DEFAULT_IPC_TIMEOUT,
            offline: false,
        }
    }
}

impl IpcConfig {
    /// Build IPC socket configuration from process environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(val) = env::var("ELYSIAN_SYSTEMD_CONTROL_SOCKET")
            && !val.is_empty()
        {
            cfg.control_socket = val;
        }
        if let Ok(val) = env::var("ELYSIAN_JOURNAL_QUERY_SOCKET")
            && !val.is_empty()
        {
            cfg.journal_socket = val;
        }
        if let Ok(val) = env::var("ELYSIAN_LOGIND_SOCKET")
            && !val.is_empty()
        {
            cfg.logind_socket = val;
        }
        if let Ok(val) = env::var("NOTIFY_SOCKET")
            && !val.is_empty()
        {
            cfg.notify_socket = Some(val);
        }
        cfg
    }
}

/// Errors returned by bounded Unix-socket IPC operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcError {
    /// Socket path failed structural or safety validation.
    InvalidSocketPath(&'static str),
    /// Target path is a symlink and was rejected.
    SymlinkRejected,
    /// Target path exists but is not a Unix domain socket.
    NotASocket,
    /// Socket path does not exist or refused connection (eligible for offline fallback).
    Unavailable(String),
    /// Unexpected I/O failure during socket transfer.
    Io(String),
    /// Request or reply frame exceeded [`MAX_IPC_FRAME_BYTES`].
    LimitExceeded(&'static str),
    /// `systemd-notify` arguments or payload were invalid.
    InvalidNotify(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSocketPath(msg) => write!(f, "invalid socket path: {msg}"),
            Self::SymlinkRejected => write!(f, "socket path is a symlink (rejected)"),
            Self::NotASocket => write!(f, "target path is not a unix socket"),
            Self::Unavailable(msg) => write!(f, "ipc socket unavailable: {msg}"),
            Self::Io(msg) => write!(f, "ipc io error: {msg}"),
            Self::LimitExceeded(what) => write!(f, "ipc limit exceeded: {what}"),
            Self::InvalidNotify(msg) => write!(f, "invalid notify payload: {msg}"),
        }
    }
}

impl std::error::Error for IpcError {}

fn is_nix_store_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let prefix = b"/nix/store";
    if bytes.len() < prefix.len() {
        return false;
    }
    if !bytes[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return false;
    }
    bytes.len() == prefix.len() || bytes[prefix.len()] == b'/'
}

/// Validate an absolute filesystem Unix domain socket path.
pub fn validate_socket_path(path: &str) -> Result<(), IpcError> {
    if path.is_empty() {
        return Err(IpcError::InvalidSocketPath("empty path"));
    }
    if path.starts_with('@') {
        return Err(IpcError::InvalidSocketPath(
            "abstract socket paths are not supported",
        ));
    }
    if !path.starts_with('/') {
        return Err(IpcError::InvalidSocketPath("path must be absolute"));
    }
    if path.len() > MAX_UNIX_SUN_PATH_BYTES {
        return Err(IpcError::InvalidSocketPath("path exceeds sun_path limit"));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(IpcError::InvalidSocketPath("control byte in path"));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(IpcError::InvalidSocketPath("parent traversal rejected"));
    }
    if is_nix_store_path(path) {
        return Err(IpcError::InvalidSocketPath(
            "mutable socket under /nix/store rejected",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn check_existing_socket(path: &str) -> Result<(), IpcError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            IpcError::Unavailable(path.to_string())
        } else {
            IpcError::Io(err.to_string())
        }
    })?;
    let ftype = meta.file_type();
    if ftype.is_symlink() {
        return Err(IpcError::SymlinkRejected);
    }
    if !ftype.is_socket() {
        return Err(IpcError::NotASocket);
    }
    Ok(())
}

#[cfg(unix)]
fn connect_unix_stream(path: &str, timeout: Duration) -> Result<UnixStream, IpcError> {
    validate_socket_path(path)?;
    check_existing_socket(path)?;
    let stream = UnixStream::connect(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            IpcError::Unavailable(err.to_string())
        }
        _ => IpcError::Io(err.to_string()),
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| IpcError::Io(err.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| IpcError::Io(err.to_string()))?;
    Ok(stream)
}

/// Send one newline-terminated JSON request over a Unix stream socket and decode the reply.
#[cfg(unix)]
pub fn send_ipc_line(path: &str, payload: &str, timeout: Duration) -> Result<CliOutput, IpcError> {
    if payload.len().saturating_add(1) > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::LimitExceeded("request frame"));
    }
    if payload.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(IpcError::InvalidSocketPath("newline or NUL in ipc request"));
    }
    let mut stream = connect_unix_stream(path, timeout)?;
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|err| IpcError::Io(err.to_string()))?;
    let _ = stream.shutdown(Shutdown::Write);

    let mut buf = Vec::new();
    let max_read = (MAX_IPC_FRAME_BYTES as u64).saturating_add(1);
    (&stream)
        .take(max_read)
        .read_to_end(&mut buf)
        .map_err(|err| IpcError::Io(err.to_string()))?;
    if buf.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::LimitExceeded("reply frame"));
    }
    let text = String::from_utf8(buf).map_err(|_| IpcError::Io("non-UTF-8 ipc reply".into()))?;
    Ok(parse_ipc_reply(&text))
}

/// Stub on non-Unix platforms that reports Unix IPC as unavailable.
#[cfg(not(unix))]
pub fn send_ipc_line(
    path: &str,
    _payload: &str,
    _timeout: Duration,
) -> Result<CliOutput, IpcError> {
    validate_socket_path(path)?;
    Err(IpcError::Unavailable("unix sockets unsupported".into()))
}

/// Build and validate an `sd_notify` KEY=VALUE payload from `systemd-notify` arguments.
pub fn build_notify_payload(args: &[&str]) -> Result<String, IpcError> {
    let mut parts: Vec<String> = Vec::new();
    let mut after_dd = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd && arg == "--ready" {
            parts.push("READY=1".to_string());
        } else if !after_dd && arg == "--reloading" {
            parts.push("RELOADING=1".to_string());
        } else if !after_dd && arg == "--stopping" {
            parts.push("STOPPING=1".to_string());
        } else if !after_dd && arg == "--watchdog" {
            parts.push("WATCHDOG=1".to_string());
        } else if !after_dd && let Some(val) = arg.strip_prefix("--status=") {
            parts.push(format!("STATUS={val}"));
        } else if !after_dd && arg == "--status" {
            i += 1;
            let Some(&val) = args.get(i) else {
                return Err(IpcError::InvalidNotify("missing value for --status".into()));
            };
            parts.push(format!("STATUS={val}"));
        } else if !after_dd && let Some(val) = arg.strip_prefix("--pid=") {
            parts.push(format!("MAINPID={val}"));
        } else if !after_dd && arg == "--pid" {
            i += 1;
            let Some(&val) = args.get(i) else {
                return Err(IpcError::InvalidNotify("missing value for --pid".into()));
            };
            parts.push(format!("MAINPID={val}"));
        } else if !after_dd && let Some(val) = arg.strip_prefix("--errno=") {
            parts.push(format!("ERRNO={val}"));
        } else if !after_dd && arg == "--errno" {
            i += 1;
            let Some(&val) = args.get(i) else {
                return Err(IpcError::InvalidNotify("missing value for --errno".into()));
            };
            parts.push(format!("ERRNO={val}"));
        } else if !after_dd && let Some(val) = arg.strip_prefix("--buserror=") {
            parts.push(format!("BUSERROR={val}"));
        } else if !after_dd && arg == "--buserror" {
            i += 1;
            let Some(&val) = args.get(i) else {
                return Err(IpcError::InvalidNotify(
                    "missing value for --buserror".into(),
                ));
            };
            parts.push(format!("BUSERROR={val}"));
        } else if !after_dd && arg.starts_with('-') {
            return Err(IpcError::InvalidNotify(format!(
                "unknown systemd-notify flag: {arg}"
            )));
        } else {
            parts.push(arg.to_string());
        }
        i += 1;
    }
    if parts.is_empty() {
        return Err(IpcError::InvalidNotify("empty notify payload".into()));
    }
    let payload = parts.join("\n");
    parse_notify_state(&payload).map_err(|err| IpcError::InvalidNotify(err.to_string()))?;
    Ok(payload)
}

/// Validate and send a `systemd-notify` payload as a Unix datagram to `socket_path`.
#[cfg(unix)]
pub fn send_notify_datagram(
    socket_path: &str,
    payload: &str,
    timeout: Duration,
) -> Result<(), IpcError> {
    validate_socket_path(socket_path)?;
    parse_notify_state(payload).map_err(|err| IpcError::InvalidNotify(err.to_string()))?;
    check_existing_socket(socket_path)?;
    let sock = UnixDatagram::unbound().map_err(|err| IpcError::Io(err.to_string()))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|err| IpcError::Io(err.to_string()))?;
    sock.send_to(payload.as_bytes(), socket_path)
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                IpcError::Unavailable(err.to_string())
            }
            _ => IpcError::Io(err.to_string()),
        })?;
    Ok(())
}

/// Stub on non-Unix platforms that validates the path and payload and returns unavailable.
#[cfg(not(unix))]
pub fn send_notify_datagram(
    socket_path: &str,
    payload: &str,
    _timeout: Duration,
) -> Result<(), IpcError> {
    validate_socket_path(socket_path)?;
    parse_notify_state(payload).map_err(|err| IpcError::InvalidNotify(err.to_string()))?;
    Err(IpcError::Unavailable("unix sockets unsupported".into()))
}

fn format_json_array(items: &[&str]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape(item));
        out.push('"');
    }
    out.push(']');
    out
}

fn encode_systemctl_request(args: &[&str]) -> String {
    let cmd = args.first().copied().unwrap_or("list-units");
    let unit = args.get(1).copied().unwrap_or("");
    format!(
        "{{\"tool\":\"systemctl\",\"cmd\":\"{}\",\"unit\":\"{}\",\"args\":{}}}",
        json_escape(cmd),
        json_escape(unit),
        format_json_array(args)
    )
}

fn encode_loginctl_request(args: &[&str]) -> String {
    let cmd = args.first().copied().unwrap_or("list-sessions");
    format!(
        "{{\"tool\":\"loginctl\",\"cmd\":\"{}\",\"args\":{}}}",
        json_escape(cmd),
        format_json_array(args)
    )
}

fn encode_journalctl_request(args: &[&str]) -> Result<String, CliOutput> {
    let mut unit: Option<&str> = None;
    let mut priority: Option<u8> = None;
    let mut limit: usize = MAX_JOURNAL_QUERY_LINES;
    let mut since_seq: Option<u64> = None;
    let mut grep: Option<&str> = None;
    let mut reverse = false;
    let mut format = "short";
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "-u" | "--unit" => {
                i += 1;
                let Some(&val) = args.get(i) else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "missing value for --unit\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                unit = Some(val);
            }
            "-b" | "--boot" | "-f" | "--follow" => {}
            "-r" | "--reverse" => reverse = true,
            "-n" | "--lines" => {
                i += 1;
                let Some(&raw) = args.get(i) else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "missing value for --lines\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                let Ok(n) = raw.parse::<usize>() else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "invalid --lines value\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                if n == 0 || n > MAX_JOURNAL_QUERY_LINES {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "--lines out of bounds\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                }
                limit = n;
            }
            "-p" | "--priority" => {
                i += 1;
                let Some(&raw) = args.get(i) else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "missing value for --priority\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                let Ok(p) = raw.parse::<u8>() else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "invalid --priority value\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                if Priority::from_u8(p).is_none() {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "priority must be in 0..=7\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                }
                priority = Some(p);
            }
            "--since-seq" => {
                i += 1;
                let Some(&raw) = args.get(i) else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "missing value for --since-seq\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                let Ok(seq) = raw.parse::<u64>() else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "invalid --since-seq value\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                since_seq = Some(seq);
            }
            "-g" | "--grep" => {
                i += 1;
                let Some(&val) = args.get(i) else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "missing value for --grep\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                grep = Some(val);
            }
            "-o" | "--output" => {
                i += 1;
                let Some(&val) = args.get(i) else {
                    return Err(CliOutput {
                        stdout: String::new(),
                        stderr: "missing value for --output\n".into(),
                        exit_code: EXIT_USAGE,
                    });
                };
                match val {
                    "json" | "short" => format = val,
                    _ => {
                        return Err(CliOutput {
                            stdout: String::new(),
                            stderr: "unsupported output format\n".into(),
                            exit_code: EXIT_USAGE,
                        });
                    }
                }
            }
            other => {
                return Err(CliOutput {
                    stdout: String::new(),
                    stderr: format!("unknown journalctl flag: {other}\n"),
                    exit_code: EXIT_USAGE,
                });
            }
        }
        i += 1;
    }

    let unit_json = match unit {
        Some(u) => format!("\"{}\"", json_escape(u)),
        None => "null".to_string(),
    };
    let prio_json = match priority {
        Some(p) => p.to_string(),
        None => "null".to_string(),
    };
    let seq_json = match since_seq {
        Some(s) => s.to_string(),
        None => "null".to_string(),
    };
    let grep_json = match grep {
        Some(g) => format!("\"{}\"", json_escape(g)),
        None => "null".to_string(),
    };
    Ok(format!(
        "{{\"tool\":\"journalctl\",\"unit\":{unit_json},\"priority\":{prio_json},\"since_seq\":{seq_json},\"limit\":{limit},\"grep\":{grep_json},\"reverse\":{reverse},\"format\":\"{format}\",\"args\":{}}}",
        format_json_array(args)
    ))
}

fn strip_offline_flag<'a>(args: &[&'a str]) -> (bool, Vec<&'a str>) {
    let mut offline = false;
    let mut after_dd = false;
    let mut filtered = Vec::with_capacity(args.len());
    for &arg in args {
        if !after_dd && arg == "--" {
            after_dd = true;
            filtered.push(arg);
        } else if !after_dd && arg == "--offline" {
            offline = true;
        } else {
            filtered.push(arg);
        }
    }
    (offline, filtered)
}

/// Dispatch a CLI tool using live Unix-socket IPC when configured and reachable,
/// falling back gracefully to in-memory [`SystemState`] on `--offline` or absent sockets.
///
/// Security errors (`SymlinkRejected`, `NotASocket`, `InvalidSocketPath`,
/// `LimitExceeded`, malformed `systemd-notify` payload) always fail closed.
pub fn dispatch_with_ipc(
    tool: CliTool,
    args: &[&str],
    state: &mut SystemState,
    cfg: &IpcConfig,
) -> CliOutput {
    let (flag_offline, filtered) = strip_offline_flag(args);
    let offline = cfg.offline || flag_offline;
    if let Err(err) = validate_args(&filtered) {
        return CliOutput {
            stdout: String::new(),
            stderr: format!("{err}\n"),
            exit_code: EXIT_USAGE,
        };
    }

    if tool == CliTool::SystemdNotify {
        let payload = match build_notify_payload(&filtered) {
            Ok(p) => p,
            Err(err) => {
                return CliOutput {
                    stdout: String::new(),
                    stderr: format!("{err}\n"),
                    exit_code: EXIT_USAGE,
                };
            }
        };
        if offline {
            return CliOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: EXIT_OK,
            };
        }
        let Some(sock) = cfg.notify_socket.as_deref() else {
            return CliOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: EXIT_OK,
            };
        };
        return match send_notify_datagram(sock, &payload, cfg.timeout) {
            Ok(()) | Err(IpcError::Unavailable(_)) => CliOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: EXIT_OK,
            },
            Err(err) => CliOutput {
                stdout: String::new(),
                stderr: format!("{err}\n"),
                exit_code: EXIT_FAILURE,
            },
        };
    }

    if !offline {
        let ipc_target = match tool {
            CliTool::Systemctl => Some((
                cfg.control_socket.as_str(),
                encode_systemctl_request(&filtered),
            )),
            CliTool::Journalctl => match encode_journalctl_request(&filtered) {
                Ok(req) => Some((cfg.journal_socket.as_str(), req)),
                Err(err_out) => return err_out,
            },
            CliTool::Loginctl => Some((
                cfg.logind_socket.as_str(),
                encode_loginctl_request(&filtered),
            )),
            _ => None,
        };
        if let Some((sock_path, req)) = ipc_target {
            match send_ipc_line(sock_path, &req, cfg.timeout) {
                Ok(out) => return out,
                Err(IpcError::Unavailable(_)) => {}
                Err(err) => {
                    return CliOutput {
                        stdout: String::new(),
                        stderr: format!("{err}\n"),
                        exit_code: EXIT_FAILURE,
                    };
                }
            }
        }
    }

    dispatch(tool, &filtered, state)
}

fn parse_ipc_reply(raw: &str) -> CliOutput {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if !trimmed.starts_with('{') {
        let stdout = if trimmed.is_empty() {
            String::new()
        } else {
            format!("{trimmed}\n")
        };
        return CliOutput {
            stdout,
            stderr: String::new(),
            exit_code: EXIT_OK,
        };
    }

    let raw_stdout = extract_json_string(trimmed, "stdout");
    let raw_stderr = extract_json_string(trimmed, "stderr");
    let has_stdout = raw_stdout.is_some();
    let has_stderr = raw_stderr.is_some();
    let stdout = raw_stdout.unwrap_or_default();
    let stderr = raw_stderr.unwrap_or_default();
    let error = extract_json_string(trimmed, "error");
    let ok = extract_json_bool(trimmed, "ok");
    let exit_code = extract_json_i32(trimmed, "exit_code").unwrap_or_else(|| {
        if ok == Some(false) || error.is_some() {
            EXIT_FAILURE
        } else {
            EXIT_OK
        }
    });

    if !has_stdout && !has_stderr {
        if let Some(err_msg) = error {
            return CliOutput {
                stdout: String::new(),
                stderr: format!("{err_msg}\n"),
                exit_code: if exit_code == EXIT_OK {
                    EXIT_FAILURE
                } else {
                    exit_code
                },
            };
        }
        if ok.is_none() {
            return CliOutput {
                stdout: format!("{trimmed}\n"),
                stderr: String::new(),
                exit_code,
            };
        }
    }
    CliOutput {
        stdout,
        stderr,
        exit_code,
    }
}

fn decode_json_string(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, &rest[idx + 1..])),
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            let (_, h) = chars.next()?;
                            hex.push(h);
                        }
                        let code = u32::from_str_radix(&hex, 16).ok()?;
                        out.push(char::from_u32(code)?);
                    }
                    _ => return None,
                }
            }
            c => out.push(c),
        }
    }
    None
}

fn skip_json_value(input: &str) -> Option<&str> {
    let s = input.trim_start();
    if s.starts_with('"') {
        let (_, rest) = decode_json_string(s)?;
        return Some(rest);
    }
    let first = s.chars().next()?;
    if first == '{' || first == '[' {
        let mut depth = 0usize;
        let mut in_str = false;
        let mut escaped = false;
        for (idx, ch) in s.char_indices() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '{' | '[' => depth += 1,
                '}' | ']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(&s[idx + 1..]);
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    let end = s.find([',', '}', ']']).unwrap_or(s.len());
    Some(&s[end..])
}

fn find_json_field<'a>(obj: &'a str, target_key: &str) -> Option<&'a str> {
    let mut s = obj.trim_start().strip_prefix('{')?;
    loop {
        s = s.trim_start();
        if s.starts_with('}') {
            return None;
        }
        let (key, after_key) = decode_json_string(s)?;
        let val_start = after_key.trim_start().strip_prefix(':')?.trim_start();
        if key == target_key {
            return Some(val_start);
        }
        let after_val = skip_json_value(val_start)?.trim_start();
        if let Some(next) = after_val.strip_prefix(',') {
            s = next;
        } else {
            return None;
        }
    }
}

fn extract_json_string(obj: &str, key: &str) -> Option<String> {
    let val = find_json_field(obj, key)?;
    let (decoded, _) = decode_json_string(val)?;
    Some(decoded)
}

fn extract_json_bool(obj: &str, key: &str) -> Option<bool> {
    let val = find_json_field(obj, key)?;
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_i32(obj: &str, key: &str) -> Option<i32> {
    let val = find_json_field(obj, key)?;
    let end = val
        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
        .unwrap_or(val.len());
    val[..end].parse::<i32>().ok()
}
