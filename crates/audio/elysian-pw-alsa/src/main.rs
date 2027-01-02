//! Clean-room ALSA PCM/CTL PipeWire bridge daemon binary (`DAB-3660`, `M54.5`).
//!
//! Serves line-framed ALSA PCM and CTL control commands over a hardened Unix
//! domain socket backed by [`elysian_pw_alsa::AlsaPcmCore`],
//! [`elysian_pw_alsa::AlsaCtlTable`], and [`elysian_pw_alsa::AtomicAlsaLatch`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use elysian_pw_alsa::{
    ALSA_CTL_MAX_VOLUME, AlsaCtlTable, AlsaPcmCore, AlsaPcmDirection, AlsaPcmState,
    AlsaPluginError, AtomicAlsaLatch,
};
use elysian_rt_audio::AlsaPcmMmapDesc;

const DEFAULT_RUNTIME_DIR: &str = "/run/elysian-pipewire";
const DEFAULT_SOCKET_NAME: &str = "alsa-bridge.sock";
const DEFAULT_MAX_CLIENTS: usize = 16;
const MAX_ALLOWED_CLIENTS: usize = 64;
const MAX_PCM_STREAMS: usize = 32;
const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const MIN_TIMEOUT_MS: u64 = 50;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_LINE_BYTES: usize = 1024;
const MAX_SUN_PATH_BYTES: usize = 107;
const SOCKET_DIR_MODE: u32 = 0o750;
const SOCKET_FILE_MODE: u32 = 0o660;

const DEFAULT_CHANNELS: u16 = 2;
const DEFAULT_SAMPLE_RATE_HZ: u32 = 48_000;
const DEFAULT_PERIOD_FRAMES: u32 = 64;
const DEFAULT_PERIODS: u32 = 3;
const DEFAULT_BYTES_PER_SAMPLE: u8 = 4;

const FORBIDDEN_DIR_PREFIXES: &[&str] = &["/tmp", "/var/tmp", "/home", "/root", "/nix/store"];

#[derive(Clone, Debug, PartialEq, Eq)]
struct BridgeConfig {
    runtime_dir: String,
    socket_name: String,
    max_clients: usize,
    timeout_ms: u64,
    max_accepts: Option<u64>,
    check_config: bool,
}

impl BridgeConfig {
    fn from_env_and_args<I>(
        env_lookup: impl Fn(&str) -> Option<String>,
        args: I,
    ) -> Result<Self, String>
    where
        I: IntoIterator<Item = String>,
    {
        let mut cfg = Self {
            runtime_dir: env_lookup("ELYSIAN_PW_ALSA_RUNTIME_DIR")
                .unwrap_or_else(|| DEFAULT_RUNTIME_DIR.to_owned()),
            socket_name: env_lookup("ELYSIAN_PW_ALSA_SOCKET_NAME")
                .unwrap_or_else(|| DEFAULT_SOCKET_NAME.to_owned()),
            max_clients: parse_env_usize(
                &env_lookup,
                "ELYSIAN_PW_ALSA_MAX_CLIENTS",
                DEFAULT_MAX_CLIENTS,
            )?,
            timeout_ms: parse_env_u64(
                &env_lookup,
                "ELYSIAN_PW_ALSA_TIMEOUT_MS",
                DEFAULT_TIMEOUT_MS,
            )?,
            max_accepts: None,
            check_config: false,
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
                "--max-clients" => {
                    let v = iter
                        .next()
                        .ok_or_else(|| "missing value for --max-clients".to_owned())?;
                    cfg.max_clients = v
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --max-clients: {v}"))?;
                }
                "--timeout-ms" => {
                    let v = iter
                        .next()
                        .ok_or_else(|| "missing value for --timeout-ms".to_owned())?;
                    cfg.timeout_ms = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --timeout-ms: {v}"))?;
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
                        "usage: elysian-pw-alsa-bridge [--runtime-dir DIR] [--socket-name NAME] [--max-clients N] [--timeout-ms MS] [--max-accepts N] [--check-config]".to_owned(),
                    );
                }
                other => {
                    return Err(format!("unknown argument: {other}"));
                }
            }
        }
        Ok(cfg)
    }

    fn validate(&self) -> Result<String, String> {
        validate_runtime_dir(&self.runtime_dir)?;
        validate_socket_name(&self.socket_name)?;
        if !(1..=MAX_ALLOWED_CLIENTS).contains(&self.max_clients) {
            return Err(format!(
                "max_clients must be in 1..={MAX_ALLOWED_CLIENTS}, got {}",
                self.max_clients
            ));
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(format!(
                "timeout_ms must be in {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}, got {}",
                self.timeout_ms
            ));
        }
        let full = join_socket_path(&self.runtime_dir, &self.socket_name);
        if full.len() > MAX_SUN_PATH_BYTES {
            return Err(format!(
                "socket path exceeds {MAX_SUN_PATH_BYTES} bytes: {}",
                full.len()
            ));
        }
        Ok(full)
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

fn parse_env_u64(
    env_lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: u64,
) -> Result<u64, String> {
    match env_lookup(key) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| format!("invalid {key}: {raw}")),
        None => Ok(default),
    }
}

fn has_forbidden_prefix(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    FORBIDDEN_DIR_PREFIXES
        .iter()
        .any(|prefix| lower == *prefix || lower.starts_with(&format!("{prefix}/")))
}

fn validate_runtime_dir(dir: &str) -> Result<(), String> {
    if dir.is_empty() || !dir.starts_with('/') {
        return Err(format!("runtime_dir must be an absolute path: {dir}"));
    }
    if dir.bytes().any(|b| b < 0x20 || b == 0x7F)
        || dir.contains('\\')
        || dir.split('/').any(|seg| seg == "..")
    {
        return Err(format!("runtime_dir contains forbidden element: {dir}"));
    }
    if has_forbidden_prefix(dir) {
        return Err(format!("runtime_dir uses denied prefix: {dir}"));
    }
    Ok(())
}

fn validate_socket_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(format!("invalid socket_name: {name}"));
    }
    Ok(())
}

fn join_socket_path(runtime_dir: &str, socket_name: &str) -> String {
    let trimmed = runtime_dir.trim_end_matches('/');
    format!("{trimmed}/{socket_name}")
}

fn ensure_runtime_dir(runtime_dir: &str) -> Result<(), String> {
    let path = Path::new(runtime_dir);
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("runtime_dir must not be a symlink: {runtime_dir}"));
            }
            if !meta.file_type().is_dir() {
                return Err(format!("runtime_dir is not a directory: {runtime_dir}"));
            }
            let mode = meta.permissions().mode();
            if (mode & 0o007) != 0 {
                return Err(format!(
                    "runtime_dir permissions {mode:#o} must not grant world access"
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => DirBuilder::new()
            .recursive(true)
            .mode(SOCKET_DIR_MODE)
            .create(path)
            .map_err(|err| format!("failed to create runtime_dir {runtime_dir}: {err}")),
        Err(e) => Err(format!("failed to stat runtime_dir {runtime_dir}: {e}")),
    }
}

fn bind_unix_socket(socket_path: &str) -> Result<UnixListener, String> {
    let path = Path::new(socket_path);
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(format!("socket path must not be a symlink: {socket_path}"));
            }
            if !ft.is_socket() {
                return Err(format!("existing path is not a unix socket: {socket_path}"));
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
        .map_err(|e| format!("failed to chmod socket {socket_path}: {e}"))?;
    Ok(listener)
}

struct BridgeState {
    streams: BTreeMap<u32, AlsaPcmCore>,
    next_stream_id: u32,
    ctl: AlsaCtlTable,
    latch: AtomicAlsaLatch,
}

impl BridgeState {
    fn new() -> Self {
        let mut ctl = AlsaCtlTable::new();
        let _ = ctl.register("Master");
        let _ = ctl.register("Capture");
        Self {
            streams: BTreeMap::new(),
            next_stream_id: 1,
            ctl,
            latch: AtomicAlsaLatch::new(),
        }
    }

    fn handle_command(&mut self, line: &str) -> String {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        let Some(&cmd) = parts.first() else {
            return "ERR invalid empty command\n".to_owned();
        };
        match cmd {
            "ping" => "OK pong\n".to_owned(),
            "pcm-open" => self.cmd_pcm_open(&parts[1..]),
            "pcm-prepare" => self.cmd_pcm_prepare(&parts[1..]),
            "pcm-start" => self.cmd_pcm_start(&parts[1..]),
            "pcm-write" => self.cmd_pcm_write(&parts[1..]),
            "pcm-read" => self.cmd_pcm_read(&parts[1..]),
            "pcm-drain" => self.cmd_pcm_drain(&parts[1..]),
            "pcm-drop" => self.cmd_pcm_drop(&parts[1..]),
            "pcm-close" => self.cmd_pcm_close(&parts[1..]),
            "ctl-get" => self.cmd_ctl_get(&parts[1..]),
            "ctl-set" => self.cmd_ctl_set(&parts[1..]),
            "ctl-list" => self.cmd_ctl_list(),
            other => format!("ERR unknown command {other}\n"),
        }
    }

    fn cmd_pcm_open(&mut self, args: &[&str]) -> String {
        if self.streams.len() >= MAX_PCM_STREAMS {
            return "ERR capacity max streams reached\n".to_owned();
        }
        let Some(&dir_s) = args.first() else {
            return "ERR usage pcm-open <playback|capture>\n".to_owned();
        };
        let direction = match dir_s {
            "playback" => AlsaPcmDirection::Playback,
            "capture" => AlsaPcmDirection::Capture,
            _ => return "ERR invalid direction\n".to_owned(),
        };
        let channels = match parse_opt_u16(args.get(1), DEFAULT_CHANNELS) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sample_rate_hz = match parse_opt_u32(args.get(2), DEFAULT_SAMPLE_RATE_HZ) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let period_frames = match parse_opt_u32(args.get(3), DEFAULT_PERIOD_FRAMES) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let periods = match parse_opt_u32(args.get(4), DEFAULT_PERIODS) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let bytes_per_sample = match parse_opt_u8(args.get(5), DEFAULT_BYTES_PER_SAMPLE) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut core = AlsaPcmCore::new(direction);
        let desc = AlsaPcmMmapDesc {
            channels,
            sample_rate_hz,
            period_frames,
            periods,
            bytes_per_sample,
        };
        match core.hw_params(desc) {
            Ok(ring_bytes) => {
                let id = self.next_stream_id;
                self.next_stream_id = self.next_stream_id.saturating_add(1);
                let ring_frames = core.ring_frames();
                self.streams.insert(id, core);
                format!("OK {id} {ring_bytes} {ring_frames}\n")
            }
            Err(err) => err_line(err),
        }
    }

    fn cmd_pcm_prepare(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "stream id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(pcm) = self.streams.get_mut(&id) else {
            return "ERR notfound stream\n".to_owned();
        };
        match pcm.prepare() {
            Ok(()) => {
                self.latch.clear_xrun();
                "OK prepared\n".to_owned()
            }
            Err(err) => err_line(err),
        }
    }

    fn cmd_pcm_start(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "stream id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(pcm) = self.streams.get_mut(&id) else {
            return "ERR notfound stream\n".to_owned();
        };
        match pcm.start() {
            Ok(()) => "OK running\n".to_owned(),
            Err(err) => err_line(err),
        }
    }

    fn cmd_pcm_write(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "stream id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let frames = match parse_req_u32(args.get(1), "frames") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(pcm) = self.streams.get_mut(&id) else {
            return "ERR notfound stream\n".to_owned();
        };
        if pcm.direction() != AlsaPcmDirection::Playback {
            return "ERR state stream is not playback\n".to_owned();
        }
        match pcm.advance_appl_ptr(frames) {
            Ok(appl_ptr) => {
                self.latch.record_period();
                format!("OK {appl_ptr} {}\n", pcm.queued_frames())
            }
            Err(err) => err_line(err),
        }
    }

    fn cmd_pcm_read(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "stream id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let frames = match parse_req_u32(args.get(1), "frames") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(pcm) = self.streams.get_mut(&id) else {
            return "ERR notfound stream\n".to_owned();
        };
        match pcm.advance_hw_ptr(frames) {
            Ok(hw_ptr) => {
                self.latch.record_period();
                format!("OK {hw_ptr} {}\n", pcm.queued_frames())
            }
            Err(err) => err_line(err),
        }
    }

    fn cmd_pcm_drain(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "stream id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(pcm) = self.streams.get_mut(&id) else {
            return "ERR notfound stream\n".to_owned();
        };
        match pcm.drain() {
            Ok(()) => "OK draining\n".to_owned(),
            Err(err) => err_line(err),
        }
    }

    fn cmd_pcm_drop(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "stream id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(pcm) = self.streams.get_mut(&id) else {
            return "ERR notfound stream\n".to_owned();
        };
        match pcm.state() {
            AlsaPcmState::Running | AlsaPcmState::Paused => {
                if let Err(err) = pcm.xrun() {
                    return err_line(err);
                }
                self.latch.latch_xrun();
                match pcm.prepare() {
                    Ok(()) => {
                        self.latch.clear_xrun();
                        "OK dropped\n".to_owned()
                    }
                    Err(err) => err_line(err),
                }
            }
            AlsaPcmState::Setup
            | AlsaPcmState::Xrun
            | AlsaPcmState::Draining
            | AlsaPcmState::Prepared => match pcm.prepare() {
                Ok(()) => {
                    self.latch.clear_xrun();
                    "OK dropped\n".to_owned()
                }
                Err(err) => err_line(err),
            },
            _ => err_line(AlsaPluginError::InvalidState),
        }
    }

    fn cmd_pcm_close(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "stream id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(mut pcm) = self.streams.remove(&id) else {
            return "ERR notfound stream\n".to_owned();
        };
        pcm.close();
        "OK closed\n".to_owned()
    }

    fn cmd_ctl_get(&self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "ctl id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        match (self.ctl.get_volume(id), self.ctl.get_mute(id)) {
            (Ok(vol), Ok(muted)) => format!("OK {vol} {muted}\n"),
            (Err(err), _) | (_, Err(err)) => err_line(err),
        }
    }

    fn cmd_ctl_set(&mut self, args: &[&str]) -> String {
        let id = match parse_req_u32(args.first(), "ctl id") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let vol = match parse_req_u32(args.get(1), "volume") {
            Ok(v) => v,
            Err(e) => return e,
        };
        if vol > ALSA_CTL_MAX_VOLUME {
            return err_line(AlsaPluginError::VolumeOutOfRange);
        }
        let mute_opt = match args.get(2) {
            Some(&"true") | Some(&"1") => Some(true),
            Some(&"false") | Some(&"0") => Some(false),
            Some(_) => return "ERR invalid mute flag\n".to_owned(),
            None => None,
        };
        if let Err(err) = self.ctl.set_volume(id, vol) {
            return err_line(err);
        }
        if let Some(muted) = mute_opt
            && let Err(err) = self.ctl.set_mute(id, muted)
        {
            return err_line(err);
        }
        "OK updated\n".to_owned()
    }

    fn cmd_ctl_list(&self) -> String {
        let entries: Vec<String> = self
            .ctl
            .elems()
            .iter()
            .map(|e| format!("{}:{}:{}:{}", e.id, e.name, e.volume, e.muted))
            .collect();
        format!("OK {}\n", entries.join(","))
    }
}

fn parse_req_u32(arg: Option<&&str>, label: &str) -> Result<u32, String> {
    let Some(&raw) = arg else {
        return Err(format!("ERR invalid missing {label}\n"));
    };
    raw.parse::<u32>()
        .map_err(|_| format!("ERR invalid {label}\n"))
}

fn parse_opt_u32(arg: Option<&&str>, default: u32) -> Result<u32, String> {
    match arg {
        Some(&raw) => raw
            .parse::<u32>()
            .map_err(|_| "ERR invalid u32 parameter\n".to_owned()),
        None => Ok(default),
    }
}

fn parse_opt_u16(arg: Option<&&str>, default: u16) -> Result<u16, String> {
    match arg {
        Some(&raw) => raw
            .parse::<u16>()
            .map_err(|_| "ERR invalid u16 parameter\n".to_owned()),
        None => Ok(default),
    }
}

fn parse_opt_u8(arg: Option<&&str>, default: u8) -> Result<u8, String> {
    match arg {
        Some(&raw) => raw
            .parse::<u8>()
            .map_err(|_| "ERR invalid u8 parameter\n".to_owned()),
        None => Ok(default),
    }
}

fn err_line(err: AlsaPluginError) -> String {
    match err {
        AlsaPluginError::InvalidState => "ERR state invalid transition\n".to_owned(),
        AlsaPluginError::InvalidDescriptor(_) => "ERR descriptor invalid hw_params\n".to_owned(),
        AlsaPluginError::InvalidFrameCount => "ERR frames invalid count\n".to_owned(),
        AlsaPluginError::Overflow => "ERR overflow arithmetic error\n".to_owned(),
        AlsaPluginError::CapacityExceeded => "ERR capacity table full\n".to_owned(),
        AlsaPluginError::NotFound => "ERR notfound element\n".to_owned(),
        AlsaPluginError::VolumeOutOfRange => "ERR volume out of range\n".to_owned(),
    }
}

fn read_bounded_line(stream: &mut UnixStream, buf: &mut Vec<u8>) -> Result<Option<String>, String> {
    buf.clear();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= MAX_LINE_BYTES {
                    return Err("line exceeded MAX_LINE_BYTES".to_owned());
                }
                buf.push(byte[0]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read failed: {e}")),
        }
    }
    let text = core::str::from_utf8(buf)
        .map_err(|_| "invalid utf-8 command".to_owned())?
        .trim_end_matches('\r')
        .to_owned();
    Ok(Some(text))
}

fn handle_client(
    mut stream: UnixStream,
    state: Arc<Mutex<BridgeState>>,
    timeout: Duration,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("set_write_timeout failed: {e}"))?;
    let mut line_buf = Vec::with_capacity(128);
    loop {
        let maybe_line = match read_bounded_line(&mut stream, &mut line_buf) {
            Ok(v) => v,
            Err(msg) => {
                let _ = stream.write_all(format!("ERR protocol {msg}\n").as_bytes());
                return Err(msg);
            }
        };
        let Some(line) = maybe_line else {
            return Ok(());
        };
        let reply = match state.lock() {
            Ok(mut guard) => guard.handle_command(&line),
            Err(_) => "ERR internal lock poisoned\n".to_owned(),
        };
        stream
            .write_all(reply.as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
    }
}

struct ActiveClientGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_listener(
    listener: UnixListener,
    state: Arc<Mutex<BridgeState>>,
    max_clients: usize,
    timeout: Duration,
    max_accepts: Option<u64>,
) -> Result<(), String> {
    let active = Arc::new(AtomicUsize::new(0));
    let mut accepted = 0u64;
    let mut workers = Vec::new();
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("elysian-pw-alsa-bridge: accept error: {e}");
                continue;
            }
        };
        let cur = active.fetch_add(1, Ordering::AcqRel);
        if cur >= max_clients {
            active.fetch_sub(1, Ordering::AcqRel);
            let mut rejected = stream;
            let _ = rejected.write_all(b"ERR busy max clients reached\n");
            continue;
        }
        let guard = ActiveClientGuard {
            counter: Arc::clone(&active),
        };
        let shared = Arc::clone(&state);
        workers.retain(|h| !h.is_finished());
        workers.push(thread::spawn(move || {
            let _guard = guard;
            let _ = handle_client(stream, shared, timeout);
        }));
        accepted = accepted.saturating_add(1);
        if let Some(limit) = max_accepts
            && accepted >= limit
        {
            break;
        }
    }
    for handle in workers {
        let _ = handle.join();
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let cfg = BridgeConfig::from_env_and_args(|k| env::var(k).ok(), env::args().skip(1))?;
    let socket_path = cfg.validate()?;
    if cfg.check_config {
        println!(
            "config ok: socket={socket_path} max_clients={} timeout_ms={}",
            cfg.max_clients, cfg.timeout_ms
        );
        return Ok(());
    }
    ensure_runtime_dir(&cfg.runtime_dir)?;
    let listener = bind_unix_socket(&socket_path)?;
    let state = Arc::new(Mutex::new(BridgeState::new()));
    let timeout = Duration::from_millis(cfg.timeout_ms);
    serve_listener(listener, state, cfg.max_clients, timeout, cfg.max_accepts)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("elysian-pw-alsa-bridge: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::symlink;

    fn send_cmd(stream: &mut UnixStream, cmd: &str) -> String {
        stream.write_all(cmd.as_bytes()).expect("write");
        stream.write_all(b"\n").expect("newline");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        reader.read_line(&mut line).expect("read_line");
        line
    }

    fn temp_private_dir(tag: &str) -> std::path::PathBuf {
        let pid = std::process::id();
        let dir = env::temp_dir().join(format!("elysian-pw-alsa-{tag}-{pid}"));
        let _ = fs::remove_dir_all(&dir);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create private dir");
        dir
    }

    #[test]
    fn config_rejects_denied_prefixes_and_bad_values() {
        let ok = BridgeConfig::from_env_and_args(
            |_| None,
            vec![
                "--runtime-dir".to_owned(),
                "/run/elysian-pipewire".to_owned(),
                "--check-config".to_owned(),
            ],
        )
        .expect("parse");
        assert!(ok.validate().is_ok());

        for bad_dir in [
            "/tmp",
            "/tmp/sub",
            "/TMP/sub",
            "/var/tmp/x",
            "/home/user",
            "/root",
            "/nix/store/foo",
            "relative/dir",
            "/run/../etc",
        ] {
            assert!(validate_runtime_dir(bad_dir).is_err(), "{bad_dir}");
        }
        assert!(validate_socket_name("../escape").is_err());
        assert!(validate_socket_name("a/b").is_err());
        assert!(validate_socket_name("").is_err());
    }

    #[test]
    fn hardened_dir_and_socket_reject_symlink_world_mode_and_regular_file() {
        let dir = temp_private_dir("hardening");
        let target = dir.join("real");
        let link = dir.join("link");
        fs::create_dir(&target).expect("mkdir");
        symlink(&target, &link).expect("symlink");
        assert!(ensure_runtime_dir(link.to_str().expect("utf8")).is_err());

        let world = dir.join("world");
        fs::create_dir(&world).expect("mkdir world");
        fs::set_permissions(&world, fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(ensure_runtime_dir(world.to_str().expect("utf8")).is_err());

        let reg = dir.join("not-a-sock");
        fs::write(&reg, b"data").expect("write");
        assert!(bind_unix_socket(reg.to_str().expect("utf8")).is_err());

        let sock_link = dir.join("sock-link");
        symlink(&reg, &sock_link).expect("sock symlink");
        assert!(bind_unix_socket(sock_link.to_str().expect("utf8")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_socket_pcm_and_ctl_round_trip() {
        let dir = temp_private_dir("ipc");
        let sock_path = dir.join("bridge.sock");
        let sock_str = sock_path.to_str().expect("utf8").to_owned();
        let listener = bind_unix_socket(&sock_str).expect("bind");
        let state = Arc::new(Mutex::new(BridgeState::new()));
        let server = thread::spawn(move || {
            serve_listener(listener, state, 4, Duration::from_secs(2), Some(1))
        });

        let mut client = UnixStream::connect(&sock_str).expect("connect");
        assert_eq!(send_cmd(&mut client, "ping"), "OK pong\n");
        let opened = send_cmd(&mut client, "pcm-open playback 2 48000 64 3 4");
        assert!(opened.starts_with("OK 1 "), "{opened}");
        assert_eq!(send_cmd(&mut client, "pcm-prepare 1"), "OK prepared\n");
        assert_eq!(send_cmd(&mut client, "pcm-start 1"), "OK running\n");
        assert_eq!(send_cmd(&mut client, "pcm-write 1 64"), "OK 64 64\n");
        assert_eq!(send_cmd(&mut client, "pcm-read 1 32"), "OK 32 32\n");
        assert_eq!(send_cmd(&mut client, "pcm-drop 1"), "OK dropped\n");
        assert_eq!(send_cmd(&mut client, "pcm-start 1"), "OK running\n");
        assert_eq!(send_cmd(&mut client, "pcm-drain 1"), "OK draining\n");
        assert_eq!(send_cmd(&mut client, "pcm-close 1"), "OK closed\n");

        assert!(send_cmd(&mut client, "ctl-get 1").starts_with("OK 65536 false"));
        assert!(send_cmd(&mut client, "ctl-set 1 999999").starts_with("ERR volume"));
        assert_eq!(
            send_cmd(&mut client, "ctl-set 1 32768 true"),
            "OK updated\n"
        );
        assert_eq!(send_cmd(&mut client, "ctl-get 1"), "OK 32768 true\n");
        assert!(send_cmd(&mut client, "ctl-list").contains("Master:32768:true"));

        drop(client);
        server.join().expect("join").expect("serve ok");
        let _ = fs::remove_dir_all(&dir);
    }
}
