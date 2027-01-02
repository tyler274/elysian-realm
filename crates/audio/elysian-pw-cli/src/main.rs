//! Multicall PipeWire/WirePlumber CLI binary (`elysian-pw-cli`).
//!
//! Dispatches `argv[0]` (or an explicit first subcommand) across `pw-cli`,
//! `pw-dump`, `pw-top`, `pw-link`, `pw-cat`, `pw-metadata`, and `wpctl`.
//! Connects to a live PipeWire Unix domain socket speaking 16-byte LE
//! `protocol-native` control frames (`Hello`, `GetRegistry`, `Sync`, `Ping`),
//! with deterministic `--offline` fallback.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use elysian_pw_cli::{
    CliError, MAX_CLI_ARGS, MAX_SNAPSHOT_NODES, NodeRow, dispatch_cli, escape_json,
    format_pw_dump_json, format_pw_top, is_safe_cli_arg,
};

/// Fixed byte width of a PipeWire `protocol-native` header.
const PW_HEADER_BYTES: usize = 16;
/// Maximum permitted message body size in bytes (`1 MiB`).
const MAX_MSG_BYTES: u32 = 1_048_576;
/// Maximum Unix socket path length in bytes (`sun_path` minus NUL).
const MAX_SUN_PATH_BYTES: usize = 107;
/// Maximum number of frames read while waiting for a `Sync`/`Done` reply.
const MAX_REPLY_FRAMES: usize = 128;
/// Default socket read/write timeout in milliseconds.
const DEFAULT_TIMEOUT_MS: u64 = 2_000;
/// Maximum allowed socket read/write timeout in milliseconds.
const MAX_TIMEOUT_MS: u64 = 30_000;
/// Default PipeWire socket file name under `XDG_RUNTIME_DIR`.
const DEFAULT_SOCKET_NAME: &str = "pipewire-0";
/// PipeWire `protocol-native` wire version sent in `Core::Hello`.
const PW_PROTOCOL_VERSION: u32 = 3;

/// `Core` proxy object ID.
const CORE_ID: u32 = 0;
/// Client-allocated `Registry` proxy object ID.
const REGISTRY_ID: u32 = 1;

/// `Core::Hello` client method opcode.
const OP_CORE_HELLO: u8 = 1;
/// `Core::Sync` client method opcode.
const OP_CORE_SYNC: u8 = 2;
/// `Core::Pong` client method opcode.
const OP_CORE_PONG: u8 = 3;
/// `Core::GetRegistry` client method opcode.
const OP_CORE_GET_REGISTRY: u8 = 5;

/// `Core::Done` server event opcode.
const OP_CORE_EVENT_DONE: u8 = 1;
/// `Core::Ping` server event opcode.
const OP_CORE_EVENT_PING: u8 = 2;
/// `Core::Error` server event opcode.
const OP_CORE_EVENT_ERROR: u8 = 3;

/// `Registry::Global` server event opcode.
const OP_REGISTRY_EVENT_GLOBAL: u8 = 0;

/// Supported multicall tool personalities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tool {
    Cli,
    Dump,
    Top,
    Link,
    Cat,
    Metadata,
    Wpctl,
}

impl Tool {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "pw-cli" => Some(Self::Cli),
            "pw-dump" => Some(Self::Dump),
            "pw-top" => Some(Self::Top),
            "pw-link" => Some(Self::Link),
            "pw-cat" => Some(Self::Cat),
            "pw-metadata" => Some(Self::Metadata),
            "wpctl" => Some(Self::Wpctl),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "pw-cli",
            Self::Dump => "pw-dump",
            Self::Top => "pw-top",
            Self::Link => "pw-link",
            Self::Cat => "pw-cat",
            Self::Metadata => "pw-metadata",
            Self::Wpctl => "wpctl",
        }
    }
}

/// Decoded 16-byte PipeWire `protocol-native` message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PwHeader {
    id: u32,
    opcode: u8,
    size: u32,
    seq: u32,
    n_fds: u32,
}

impl PwHeader {
    const fn encode(self) -> Result<[u8; PW_HEADER_BYTES], &'static str> {
        if self.size > MAX_MSG_BYTES {
            return Err("message body exceeds MAX_MSG_BYTES");
        }
        if self.n_fds != 0 {
            return Err("SCM_RIGHTS file descriptors are not supported");
        }
        let word1 = ((self.opcode as u32) << 24) | (self.size & 0x00FF_FFFF);
        let b0 = self.id.to_le_bytes();
        let b1 = word1.to_le_bytes();
        let b2 = self.seq.to_le_bytes();
        let b3 = self.n_fds.to_le_bytes();
        Ok([
            b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3],
            b3[0], b3[1], b3[2], b3[3],
        ])
    }

    const fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < PW_HEADER_BYTES {
            return Err("truncated protocol-native header");
        }
        let id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let word1 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let seq = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let n_fds = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let opcode = (word1 >> 24) as u8;
        let size = word1 & 0x00FF_FFFF;
        if size > MAX_MSG_BYTES {
            return Err("message body exceeds MAX_MSG_BYTES");
        }
        if n_fds != 0 {
            return Err("unexpected SCM_RIGHTS file descriptors in reply");
        }
        Ok(Self {
            id,
            opcode,
            size,
            seq,
            n_fds,
        })
    }
}

/// Parsed CLI invocation parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Invocation {
    tool: Tool,
    socket_override: Option<String>,
    offline: bool,
    timeout_ms: u64,
    show_help: bool,
    show_version: bool,
    args: Vec<String>,
}

/// Result of a live `protocol-native` session query.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LiveSession {
    socket_path: String,
    nodes: Vec<NodeRow>,
    hello_acked: bool,
    sync_seq: u32,
    ping_acked: bool,
}

fn usage_text() -> &'static str {
    "usage: elysian-pw-cli|pw-cli|pw-dump|pw-top|pw-link|pw-cat|pw-metadata|wpctl \
[--socket PATH] [--offline] [--timeout-ms MS] [ARGS...]"
}

fn basename(arg0: &str) -> &str {
    Path::new(arg0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(arg0)
}

fn parse_invocation(raw_args: &[String]) -> Result<Invocation, String> {
    let prog = raw_args.first().map_or("elysian-pw-cli", String::as_str);
    let mut tool = Tool::from_name(basename(prog));
    let mut socket_override: Option<String> = None;
    let mut offline = false;
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut show_help = false;
    let mut show_version = false;
    let mut positional: Vec<String> = Vec::new();
    let mut after_double_dash = false;

    let mut idx = 1usize;
    while idx < raw_args.len() {
        let arg = &raw_args[idx];
        if !after_double_dash {
            match arg.as_str() {
                "--" => {
                    after_double_dash = true;
                    idx += 1;
                    continue;
                }
                "--help" | "-h" => {
                    show_help = true;
                    idx += 1;
                    continue;
                }
                "--version" | "-V" => {
                    show_version = true;
                    idx += 1;
                    continue;
                }
                "--offline" => {
                    offline = true;
                    idx += 1;
                    continue;
                }
                "--socket" => {
                    idx += 1;
                    let value = raw_args
                        .get(idx)
                        .ok_or_else(|| String::from("missing value for --socket"))?;
                    validate_socket_path(value)?;
                    socket_override = Some(value.clone());
                    idx += 1;
                    continue;
                }
                "--timeout-ms" => {
                    idx += 1;
                    let value = raw_args
                        .get(idx)
                        .ok_or_else(|| String::from("missing value for --timeout-ms"))?;
                    let parsed = value
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --timeout-ms value: {value}"))?;
                    if parsed == 0 || parsed > MAX_TIMEOUT_MS {
                        return Err(format!(
                            "--timeout-ms must be in 1..={MAX_TIMEOUT_MS}, got {parsed}"
                        ));
                    }
                    timeout_ms = parsed;
                    idx += 1;
                    continue;
                }
                _ => {
                    if let Some(rest) = arg.strip_prefix("--socket=") {
                        validate_socket_path(rest)?;
                        socket_override = Some(rest.to_owned());
                        idx += 1;
                        continue;
                    }
                    if let Some(rest) = arg.strip_prefix("--timeout-ms=") {
                        let parsed = rest
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --timeout-ms value: {rest}"))?;
                        if parsed == 0 || parsed > MAX_TIMEOUT_MS {
                            return Err(format!(
                                "--timeout-ms must be in 1..={MAX_TIMEOUT_MS}, got {parsed}"
                            ));
                        }
                        timeout_ms = parsed;
                        idx += 1;
                        continue;
                    }
                }
            }
        }
        if tool.is_none()
            && let Some(explicit) = Tool::from_name(arg)
        {
            tool = Some(explicit);
            idx += 1;
            continue;
        }
        positional.push(arg.clone());
        idx += 1;
    }

    if show_help || show_version {
        return Ok(Invocation {
            tool: tool.unwrap_or(Tool::Cli),
            socket_override,
            offline,
            timeout_ms,
            show_help,
            show_version,
            args: positional,
        });
    }

    let resolved_tool =
        tool.ok_or_else(|| format!("unknown PipeWire CLI tool or subcommand\n{}", usage_text()))?;

    if positional.len() > MAX_CLI_ARGS {
        return Err(format!(
            "too many arguments ({} > max {MAX_CLI_ARGS})",
            positional.len()
        ));
    }
    for arg in &positional {
        if !is_safe_cli_arg(arg) {
            return Err(format!("rejected unsafe CLI argument: {arg}"));
        }
    }

    Ok(Invocation {
        tool: resolved_tool,
        socket_override,
        offline,
        timeout_ms,
        show_help,
        show_version,
        args: positional,
    })
}

fn validate_socket_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err(String::from("socket path must not be empty"));
    }
    if path.len() > MAX_SUN_PATH_BYTES {
        return Err(format!(
            "socket path exceeds sun_path limit ({} > {MAX_SUN_PATH_BYTES})",
            path.len()
        ));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(String::from("socket path contains control bytes"));
    }
    for segment in path.split('/') {
        if segment == ".." {
            return Err(String::from("socket path must not contain '..' segments"));
        }
    }
    Ok(())
}

fn resolve_socket_path(
    socket_override: Option<&str>,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<(Option<String>, bool), String> {
    if let Some(explicit) = socket_override {
        validate_socket_path(explicit)?;
        return Ok((Some(explicit.to_owned()), true));
    }
    if let Some(from_env) = env_lookup("ELYSIAN_PW_SOCKET_PATH")
        && !from_env.is_empty()
    {
        validate_socket_path(&from_env)?;
        return Ok((Some(from_env), false));
    }
    if let Some(runtime_dir) = env_lookup("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        let joined = format!(
            "{}/{DEFAULT_SOCKET_NAME}",
            runtime_dir.trim_end_matches('/')
        );
        validate_socket_path(&joined)?;
        return Ok((Some(joined), false));
    }
    Ok((None, false))
}

fn open_validated_socket(path: &str, timeout: Duration) -> Result<UnixStream, String> {
    validate_socket_path(path)?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("failed to stat socket {path}: {e}"))?;
    let ftype = meta.file_type();
    if ftype.is_symlink() {
        return Err(format!("refusing symlink socket path: {path}"));
    }
    if !ftype.is_socket() {
        return Err(format!("path is not a Unix domain socket: {path}"));
    }
    let stream = UnixStream::connect(path)
        .map_err(|e| format!("failed to connect to socket {path}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("failed to set socket read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("failed to set socket write timeout: {e}"))?;
    Ok(stream)
}

fn write_frame(
    stream: &mut UnixStream,
    id: u32,
    opcode: u8,
    seq: u32,
    payload: &[u8],
) -> Result<(), String> {
    let size = u32::try_from(payload.len()).map_err(|_| String::from("payload length overflow"))?;
    let hdr = PwHeader {
        id,
        opcode,
        size,
        seq,
        n_fds: 0,
    }
    .encode()
    .map_err(String::from)?;
    stream
        .write_all(&hdr)
        .map_err(|e| format!("failed to write frame header: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("failed to write frame body: {e}"))?;
    }
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> Result<(PwHeader, Vec<u8>), String> {
    let mut hdr_buf = [0u8; PW_HEADER_BYTES];
    stream
        .read_exact(&mut hdr_buf)
        .map_err(|e| format!("failed to read frame header: {e}"))?;
    let hdr = PwHeader::decode(&hdr_buf).map_err(String::from)?;
    let mut payload = vec![0u8; hdr.size as usize];
    if hdr.size > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| format!("failed to read frame body: {e}"))?;
    }
    Ok((hdr, payload))
}

/// Parses a `Registry::Global` payload into a [`NodeRow`].
///
/// Accepts deterministic tab-separated records (`id\tname\trate_hz\tquantum\trunning`)
/// emitted by clean-room daemons. Non-matching/empty payloads return `None`.
fn parse_global_node_payload(payload: &[u8]) -> Option<NodeRow> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let mut fields = text.split('\t');
    let id = fields.next()?.parse::<u32>().ok()?;
    let name = fields.next()?.to_owned();
    if name.is_empty() {
        return None;
    }
    let rate_hz = fields.next()?.parse::<u32>().ok()?;
    let quantum = fields.next()?.parse::<u32>().ok()?;
    let running_raw = fields.next()?;
    let running = match running_raw {
        "1" | "true" | "R" => true,
        "0" | "false" | "S" => false,
        _ => return None,
    };
    Some(NodeRow {
        id,
        name,
        rate_hz,
        quantum,
        running,
    })
}

fn query_live_daemon(
    socket_path: &str,
    timeout: Duration,
    send_ping: bool,
) -> Result<LiveSession, String> {
    let mut stream = open_validated_socket(socket_path, timeout)?;
    let mut seq = 1u32;

    // 1. Core::Hello (version = 3)
    write_frame(
        &mut stream,
        CORE_ID,
        OP_CORE_HELLO,
        seq,
        &PW_PROTOCOL_VERSION.to_le_bytes(),
    )?;
    seq = seq.saturating_add(1);

    // 2. Core::GetRegistry (registry_id = 1, version = 3)
    let mut reg_req = [0u8; 8];
    reg_req[..4].copy_from_slice(&REGISTRY_ID.to_le_bytes());
    reg_req[4..8].copy_from_slice(&PW_PROTOCOL_VERSION.to_le_bytes());
    write_frame(&mut stream, CORE_ID, OP_CORE_GET_REGISTRY, seq, &reg_req)?;
    seq = seq.saturating_add(1);

    // 3. Optional Core::Ping check (sent as event/method probe seq)
    let ping_seq = if send_ping {
        let cur = seq;
        write_frame(
            &mut stream,
            CORE_ID,
            OP_CORE_EVENT_PING,
            cur,
            &cur.to_le_bytes(),
        )?;
        seq = seq.saturating_add(1);
        Some(cur)
    } else {
        None
    };

    // 4. Core::Sync (flushes all queued Registry::Global events)
    let sync_seq = seq;
    write_frame(
        &mut stream,
        CORE_ID,
        OP_CORE_SYNC,
        sync_seq,
        &sync_seq.to_le_bytes(),
    )?;

    let mut nodes: Vec<NodeRow> = Vec::new();
    let mut hello_acked = false;
    let mut ping_acked = false;

    for _ in 0..MAX_REPLY_FRAMES {
        let (hdr, payload) = read_frame(&mut stream)?;
        match (hdr.id, hdr.opcode) {
            (CORE_ID, OP_CORE_EVENT_ERROR) => {
                let msg = String::from_utf8_lossy(&payload);
                return Err(format!("daemon returned Core::Error: {msg}"));
            }
            (CORE_ID, OP_CORE_HELLO) => {
                hello_acked = true;
            }
            (CORE_ID, OP_CORE_EVENT_PING) => {
                // Answer server-initiated Ping with Core::Pong.
                if ping_seq == Some(hdr.seq) {
                    ping_acked = true;
                } else {
                    write_frame(&mut stream, CORE_ID, OP_CORE_PONG, hdr.seq, &payload)?;
                }
            }
            (CORE_ID, OP_CORE_PONG) => {
                if ping_seq == Some(hdr.seq) {
                    ping_acked = true;
                }
            }
            (CORE_ID, OP_CORE_GET_REGISTRY) => {
                // Compatibility with minimal echo-ack daemons.
                hello_acked = true;
            }
            (REGISTRY_ID, OP_REGISTRY_EVENT_GLOBAL) => {
                if nodes.len() >= MAX_SNAPSHOT_NODES {
                    return Err(format!(
                        "daemon returned more than {MAX_SNAPSHOT_NODES} registry nodes"
                    ));
                }
                if let Some(row) = parse_global_node_payload(&payload) {
                    nodes.push(row);
                }
            }
            (CORE_ID, OP_CORE_EVENT_DONE) | (CORE_ID, OP_CORE_SYNC) => {
                if hdr.seq == sync_seq {
                    return Ok(LiveSession {
                        socket_path: socket_path.to_owned(),
                        nodes,
                        hello_acked,
                        sync_seq,
                        ping_acked,
                    });
                }
            }
            _ => {}
        }
    }

    Err(format!(
        "exceeded MAX_REPLY_FRAMES ({MAX_REPLY_FRAMES}) waiting for Core::Done"
    ))
}

fn default_offline_nodes() -> Vec<NodeRow> {
    vec![
        NodeRow {
            id: 1,
            name: String::from("elysian.default.sink"),
            rate_hz: 48_000,
            quantum: 256,
            running: true,
        },
        NodeRow {
            id: 2,
            name: String::from("elysian.default.source"),
            rate_hz: 48_000,
            quantum: 256,
            running: false,
        },
    ]
}

fn format_wpctl(args: &[&str], nodes: &[NodeRow], source_label: &str) -> Result<String, CliError> {
    let sub = args.first().copied().unwrap_or("status");
    match sub {
        "status" => {
            let mut out = format!("PipeWire ({source_label})\nAudio\n |- Sinks:\n");
            for n in nodes {
                let mark = if n.running { "*" } else { " " };
                out.push_str(&format!(
                    " |  {mark} {:>3}. {} [rate={} quantum={}]\n",
                    n.id, n.name, n.rate_hz, n.quantum
                ));
            }
            Ok(out)
        }
        "get-volume" => {
            let target = args.get(1).copied().unwrap_or("@DEFAULT_AUDIO_SINK@");
            Ok(format!("Volume: 1.00 ({})", escape_json(target)))
        }
        "set-volume" | "set-mute" => {
            if args.len() < 3 {
                return Err(CliError::InvalidArg);
            }
            Ok(format!("wpctl {sub} {} {}", args[1], args[2]))
        }
        "set-default" => {
            if args.len() < 2 {
                return Err(CliError::InvalidArg);
            }
            Ok(format!("wpctl set-default {}", args[1]))
        }
        _ => Err(CliError::InvalidArg),
    }
}

fn render_tool_output(
    inv: &Invocation,
    nodes: &[NodeRow],
    live: Option<&LiveSession>,
) -> Result<String, String> {
    let arg_refs: Vec<&str> = inv.args.iter().map(String::as_str).collect();
    let source_label = live.map_or("offline", |s| s.socket_path.as_str());

    match inv.tool {
        Tool::Top => format_pw_top(nodes).map_err(|e| format!("pw-top failed: {e:?}")),
        Tool::Dump => format_pw_dump_json(nodes).map_err(|e| format!("pw-dump failed: {e:?}")),
        Tool::Cli => {
            if arg_refs.first().copied() == Some("ping") {
                if let Some(session) = live {
                    return Ok(format!(
                        "pw-cli ping ok (socket={}, hello_acked={}, sync_seq={}, ping_acked={})",
                        session.socket_path,
                        session.hello_acked,
                        session.sync_seq,
                        session.ping_acked
                    ));
                }
                return Ok(String::from("pw-cli ping offline"));
            }
            if arg_refs.first().copied() == Some("list-objects") {
                let mut out = format!(
                    "pw-cli objects (source={source_label}, count={})\n",
                    nodes.len()
                );
                for n in nodes {
                    let state = if n.running { "running" } else { "suspended" };
                    out.push_str(&format!(
                        "  id={}, name={}, rate_hz={}, quantum={}, state={state}\n",
                        n.id, n.name, n.rate_hz, n.quantum
                    ));
                }
                return Ok(out);
            }
            dispatch_cli(inv.tool.as_str(), &arg_refs, nodes)
                .map_err(|e| format!("pw-cli failed: {e:?}"))
        }
        Tool::Wpctl => {
            format_wpctl(&arg_refs, nodes, source_label).map_err(|e| format!("wpctl failed: {e:?}"))
        }
        Tool::Link => {
            if arg_refs.is_empty() {
                return format_pw_top(nodes).map_err(|e| format!("pw-link failed: {e:?}"));
            }
            dispatch_cli(inv.tool.as_str(), &arg_refs, nodes)
                .map_err(|e| format!("pw-link failed: {e:?}"))
        }
        Tool::Cat | Tool::Metadata => dispatch_cli(inv.tool.as_str(), &arg_refs, nodes)
            .map_err(|e| format!("{} failed: {e:?}", inv.tool.as_str())),
    }
}

fn run(raw_args: &[String], env_lookup: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let inv = parse_invocation(raw_args)?;
    if inv.show_help {
        return Ok(usage_text().to_owned());
    }
    if inv.show_version {
        return Ok(format!(
            "elysian-pw-cli {} (protocol-native v{PW_PROTOCOL_VERSION})",
            env!("CARGO_PKG_VERSION")
        ));
    }

    if inv.offline {
        let nodes = default_offline_nodes();
        return render_tool_output(&inv, &nodes, None);
    }

    let timeout = Duration::from_millis(inv.timeout_ms);
    let send_ping = inv.tool == Tool::Cli && inv.args.first().map(String::as_str) == Some("ping");
    let (candidate, explicit) = resolve_socket_path(inv.socket_override.as_deref(), env_lookup)?;

    if let Some(socket_path) = candidate {
        if explicit {
            let session = query_live_daemon(&socket_path, timeout, send_ping)?;
            return render_tool_output(&inv, &session.nodes, Some(&session));
        }
        match fs::symlink_metadata(&socket_path) {
            Ok(_) => {
                let session = query_live_daemon(&socket_path, timeout, send_ping)?;
                return render_tool_output(&inv, &session.nodes, Some(&session));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("failed to stat socket {socket_path}: {e}")),
        }
    }

    let nodes = default_offline_nodes();
    render_tool_output(&inv, &nodes, None)
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().collect();
    match run(&raw_args, |key| env::var(key).ok()) {
        Ok(output) => {
            let mut stdout = io::stdout().lock();
            if stdout.write_all(output.as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            if !output.ends_with('\n') && stdout.write_all(b"\n").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let _ = writeln!(io::stderr().lock(), "elysian-pw-cli: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    struct TempSocketDir {
        dir: PathBuf,
    }

    impl TempSocketDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = env::temp_dir().join(format!("pwc-{}-{}-{tag}", std::process::id(), id));
            fs::create_dir_all(&dir).expect("create temp socket dir");
            Self { dir }
        }

        fn socket_path(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }
    }

    impl Drop for TempSocketDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn header_roundtrip_and_fail_closed_validation() {
        let hdr = PwHeader {
            id: CORE_ID,
            opcode: OP_CORE_SYNC,
            size: 4,
            seq: 42,
            n_fds: 0,
        };
        let enc = hdr.encode().expect("encode");
        assert_eq!(PwHeader::decode(&enc).expect("decode"), hdr);
        assert!(PwHeader::decode(&enc[..8]).is_err());

        let mut bad_fds = enc;
        bad_fds[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(PwHeader::decode(&bad_fds).is_err());

        let mut too_big = enc;
        let word1 = ((OP_CORE_SYNC as u32) << 24) | (MAX_MSG_BYTES + 1);
        too_big[4..8].copy_from_slice(&word1.to_le_bytes());
        assert!(PwHeader::decode(&too_big).is_err());
    }

    #[test]
    fn multicall_argv0_and_explicit_subcommand() {
        for (argv0, expected) in [
            ("pw-cli", Tool::Cli),
            ("/usr/bin/pw-dump", Tool::Dump),
            ("pw-top", Tool::Top),
            ("pw-link", Tool::Link),
            ("pw-cat", Tool::Cat),
            ("pw-metadata", Tool::Metadata),
            ("/nix/store/x/bin/wpctl", Tool::Wpctl),
        ] {
            let inv = parse_invocation(&svec(&[argv0])).expect("parse");
            assert_eq!(inv.tool, expected);
        }

        let explicit =
            parse_invocation(&svec(&["elysian-pw-cli", "pw-dump", "--offline"])).expect("explicit");
        assert_eq!(explicit.tool, Tool::Dump);
        assert!(explicit.offline);
        assert!(parse_invocation(&svec(&["elysian-pw-cli", "unknown-cmd"])).is_err());
    }

    #[test]
    fn socket_path_precedence_and_rejection() {
        let env_fn = |k: &str| match k {
            "ELYSIAN_PW_SOCKET_PATH" => Some(String::from("/run/elysian/pw-env.sock")),
            "XDG_RUNTIME_DIR" => Some(String::from("/run/user/1000")),
            _ => None,
        };
        assert_eq!(
            resolve_socket_path(Some("/run/override.sock"), env_fn).expect("override"),
            (Some(String::from("/run/override.sock")), true)
        );
        assert_eq!(
            resolve_socket_path(None, env_fn).expect("env"),
            (Some(String::from("/run/elysian/pw-env.sock")), false)
        );
        let xdg_only = |k: &str| match k {
            "XDG_RUNTIME_DIR" => Some(String::from("/run/user/1000/")),
            _ => None,
        };
        assert_eq!(
            resolve_socket_path(None, xdg_only).expect("xdg"),
            (Some(String::from("/run/user/1000/pipewire-0")), false)
        );
        assert!(validate_socket_path("").is_err());
        assert!(validate_socket_path("/run/../bad.sock").is_err());
        assert!(validate_socket_path("/run/bad\x00.sock").is_err());
        let long = format!("/{}", "a".repeat(MAX_SUN_PATH_BYTES));
        assert!(validate_socket_path(&long).is_err());

        let tmp = TempSocketDir::new("sockcheck");
        let reg = tmp.socket_path("plain");
        fs::write(&reg, b"not a socket").expect("write regular file");
        assert!(open_validated_socket(reg.to_str().unwrap(), Duration::from_secs(1)).is_err());

        let link = tmp.socket_path("sym");
        std::os::unix::fs::symlink(&reg, &link).expect("create symlink");
        assert!(open_validated_socket(link.to_str().unwrap(), Duration::from_secs(1)).is_err());
    }

    #[test]
    fn live_mock_daemon_registry_sync_and_formats() {
        let tmp = TempSocketDir::new("live");
        let sock = tmp.socket_path("pw0");
        let listener = UnixListener::bind(&sock).expect("bind mock daemon");
        let sock_str = sock.to_str().expect("utf8 path").to_owned();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let (h1, _) = read_frame(&mut conn).expect("read hello");
            assert_eq!((h1.id, h1.opcode), (CORE_ID, OP_CORE_HELLO));
            write_frame(&mut conn, CORE_ID, OP_CORE_HELLO, h1.seq, &[]).expect("ack hello");

            let (h2, _) = read_frame(&mut conn).expect("read get_registry");
            assert_eq!((h2.id, h2.opcode), (CORE_ID, OP_CORE_GET_REGISTRY));
            write_frame(
                &mut conn,
                REGISTRY_ID,
                OP_REGISTRY_EVENT_GLOBAL,
                h2.seq,
                b"10\talsa_output.main\t48000\t256\t1",
            )
            .expect("send global 1");
            write_frame(
                &mut conn,
                REGISTRY_ID,
                OP_REGISTRY_EVENT_GLOBAL,
                h2.seq,
                b"11\tapp\"quoted\t48000\t128\t0",
            )
            .expect("send global 2");

            let (h3, _) = read_frame(&mut conn).expect("read sync");
            assert_eq!((h3.id, h3.opcode), (CORE_ID, OP_CORE_SYNC));
            write_frame(&mut conn, CORE_ID, OP_CORE_EVENT_DONE, h3.seq, &[]).expect("send done");
        });

        let dump = run(&svec(&["pw-dump", "--socket", &sock_str]), |_| None).expect("pw-dump live");
        assert!(dump.contains("\"id\":10"));
        assert!(dump.contains("alsa_output.main"));
        assert!(dump.contains("app\\\"quoted"));
        server.join().expect("server thread");
    }

    #[test]
    fn live_mock_daemon_ping_and_echo_ack_compat() {
        let tmp = TempSocketDir::new("ping");
        let sock = tmp.socket_path("pw1");
        let listener = UnixListener::bind(&sock).expect("bind mock daemon");
        let sock_str = sock.to_str().expect("utf8 path").to_owned();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            for _ in 0..4 {
                let (h, _) = read_frame(&mut conn).expect("read frame");
                let opcode = if h.opcode == OP_CORE_EVENT_PING {
                    OP_CORE_PONG
                } else {
                    h.opcode
                };
                write_frame(&mut conn, h.id, opcode, h.seq, &[]).expect("echo reply");
            }
        });

        let out =
            run(&svec(&["pw-cli", "--socket", &sock_str, "ping"]), |_| None).expect("pw-cli ping");
        assert!(out.contains("pw-cli ping ok"));
        assert!(out.contains("ping_acked=true"));
        server.join().expect("server thread");
    }

    #[test]
    fn live_mock_daemon_rejects_nonzero_fds() {
        let tmp = TempSocketDir::new("badfd");
        let sock = tmp.socket_path("pw2");
        let listener = UnixListener::bind(&sock).expect("bind mock daemon");
        let sock_str = sock.to_str().expect("utf8 path").to_owned();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            // Drain all three client frames before replying so the client
            // always reaches read_frame instead of racing on EPIPE.
            for _ in 0..3 {
                let _ = read_frame(&mut conn);
            }
            let mut raw = [0u8; PW_HEADER_BYTES];
            raw[12..16].copy_from_slice(&1u32.to_le_bytes());
            let _ = conn.write_all(&raw);
        });

        let err = run(&svec(&["pw-top", "--socket", &sock_str]), |_| None)
            .expect_err("must fail closed on n_fds != 0");
        assert!(err.contains("SCM_RIGHTS"));
        server.join().expect("server thread");
    }

    #[test]
    fn offline_all_seven_tools_and_wpctl_escaping() {
        let env_none = |_: &str| None;
        for args in [
            &["pw-cli", "--offline", "list-objects"][..],
            &["pw-dump", "--offline"][..],
            &["pw-top", "--offline"][..],
            &["pw-link", "--offline", "src:out", "dst:in"][..],
            &["pw-cat", "--offline", "--playback"][..],
            &["pw-metadata", "--offline", "clock.force-quantum"][..],
            &["wpctl", "--offline", "status"][..],
        ] {
            assert!(run(&svec(args), env_none).is_ok(), "failed for {args:?}");
        }
        let vol = format_wpctl(&["get-volume", "sink\"a"], &[], "offline").expect("vol");
        assert!(vol.contains("sink\\\"a"));
        assert!(format_wpctl(&["set-volume", "1"], &[], "offline").is_err());
    }
}
