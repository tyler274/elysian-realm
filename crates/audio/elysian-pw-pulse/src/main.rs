//! Live clean-room PulseAudio native compatibility daemon (`DAB-3660`, `DAB-3462`).
//!
//! Serves bounded PulseAudio native tagstruct commands over a hardened Unix
//! domain socket (`pulse/native` by default) backed by [`elysian_pw_pulse`].

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use elysian_pw_pulse::{
    AtomicPulseLatch, FrameHeader, PA_DEFAULT_CHANNEL, PA_MAX_TAGSTRUCT_BYTES, PA_MAX_VOLUME,
    PA_NATIVE_DESCRIPTOR_BYTES, PulseCommand, PulseDeviceInfo, PulseError, PulseReply,
    PulseServerState, TagReader, TagValue, TagWriter, decode_frame_header, encode_frame_header,
};

const DEFAULT_RUNTIME_DIR: &str = "/run/elysian-pipewire";
const DEFAULT_SOCKET_NAME: &str = "pulse/native";
const DEFAULT_SERVER_NAME: &str = "elysian-pipewire-pulse";
const DEFAULT_SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_SINK_NAME: &str = "elysian-default-sink";
const DEFAULT_SOURCE_NAME: &str = "elysian-default-source";

const DEFAULT_MAX_CLIENTS: usize = 32;
const MAX_ALLOWED_CLIENTS: usize = 64;
const DEFAULT_IO_TIMEOUT_MS: u64 = 5_000;
const MIN_IO_TIMEOUT_MS: u64 = 50;
const MAX_IO_TIMEOUT_MS: u64 = 60_000;
const MAX_SOCKET_PATH_BYTES: usize = 107;
const MAX_SOCKET_NAME_BYTES: usize = 64;
const MAX_SOCKET_NAME_DEPTH: usize = 4;

const SOCKET_DIR_MODE: u32 = 0o750;
const SOCKET_FILE_MODE: u32 = 0o660;

const PA_COMMAND_ERROR: u32 = 0;
const PA_COMMAND_REPLY: u32 = 2;
const PA_COMMAND_CREATE_PLAYBACK_STREAM: u32 = 3;
const PA_COMMAND_DELETE_PLAYBACK_STREAM: u32 = 4;
const PA_COMMAND_CREATE_RECORD_STREAM: u32 = 5;
const PA_COMMAND_DELETE_RECORD_STREAM: u32 = 6;
const PA_COMMAND_AUTH: u32 = 8;
const PA_COMMAND_SET_CLIENT_NAME: u32 = 9;
const PA_COMMAND_DRAIN_PLAYBACK_STREAM: u32 = 12;
const PA_COMMAND_GET_SERVER_INFO: u32 = 20;
const PA_COMMAND_GET_SINK_INFO_LIST: u32 = 22;
const PA_COMMAND_GET_SOURCE_INFO_LIST: u32 = 24;
const PA_COMMAND_SUBSCRIBE: u32 = 35;
const PA_COMMAND_SET_SINK_VOLUME: u32 = 36;
const PA_COMMAND_SET_SINK_MUTE: u32 = 39;
const PA_COMMAND_CORK_PLAYBACK_STREAM: u32 = 41;
const PA_COMMAND_FLUSH_PLAYBACK_STREAM: u32 = 42;

const BLOCKED_RUNTIME_PREFIXES: [&str; 11] = [
    "/dev",
    "/etc",
    "/boot",
    "/proc",
    "/sys",
    "/var/lib/sbctl",
    "/nix/store",
    "/tmp",
    "/var/tmp",
    "/home",
    "/root",
];

enum CliAction {
    Run(DaemonConfig),
    ExitMessage(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DaemonConfig {
    runtime_dir: String,
    socket_name: String,
    max_clients: usize,
    io_timeout_ms: u64,
    check_config: bool,
    max_accepts: Option<u64>,
}

impl DaemonConfig {
    fn from_env_and_args<I>(
        env_lookup: impl Fn(&str) -> Option<String>,
        args: I,
    ) -> Result<CliAction, String>
    where
        I: IntoIterator<Item = String>,
    {
        let runtime_dir = env_lookup("ELYSIAN_PW_PULSE_RUNTIME_DIR")
            .or_else(|| env_lookup("ELYSIAN_PW_RUNTIME_DIR"))
            .unwrap_or_else(|| DEFAULT_RUNTIME_DIR.to_owned());
        let socket_name = env_lookup("ELYSIAN_PW_PULSE_SOCKET_NAME")
            .unwrap_or_else(|| DEFAULT_SOCKET_NAME.to_owned());

        let mut cfg = Self {
            runtime_dir,
            socket_name,
            max_clients: parse_env_usize(
                &env_lookup,
                "ELYSIAN_PW_PULSE_MAX_CLIENTS",
                DEFAULT_MAX_CLIENTS,
            )?,
            io_timeout_ms: parse_env_u64(
                &env_lookup,
                "ELYSIAN_PW_PULSE_IO_TIMEOUT_MS",
                DEFAULT_IO_TIMEOUT_MS,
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
                "--max-clients" => {
                    let raw = iter
                        .next()
                        .ok_or_else(|| "missing value for --max-clients".to_owned())?;
                    cfg.max_clients = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --max-clients: {raw}"))?;
                }
                "--io-timeout-ms" => {
                    let raw = iter
                        .next()
                        .ok_or_else(|| "missing value for --io-timeout-ms".to_owned())?;
                    cfg.io_timeout_ms = raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --io-timeout-ms: {raw}"))?;
                }
                "--max-accepts" => {
                    let raw = iter
                        .next()
                        .ok_or_else(|| "missing value for --max-accepts".to_owned())?;
                    let n = raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --max-accepts: {raw}"))?;
                    if n == 0 {
                        return Err("--max-accepts must be >= 1".to_owned());
                    }
                    cfg.max_accepts = Some(n);
                }
                "--check-config" => {
                    cfg.check_config = true;
                }
                "--version" | "-V" => {
                    return Ok(CliAction::ExitMessage(format!(
                        "{DEFAULT_SERVER_NAME} {DEFAULT_SERVER_VERSION}"
                    )));
                }
                "--help" | "-h" => {
                    return Ok(CliAction::ExitMessage(
                        "usage: elysian-pipewire-pulse [--runtime-dir DIR] [--socket-name NAME] [--max-clients N] [--io-timeout-ms MS] [--max-accepts N] [--check-config] [--version]".to_owned(),
                    ));
                }
                other => {
                    return Err(format!("unknown argument: {other}"));
                }
            }
        }
        cfg.validate()?;
        Ok(CliAction::Run(cfg))
    }

    fn validate(&self) -> Result<(), String> {
        let _ = validate_socket_path(&self.runtime_dir, &self.socket_name)?;
        if self.max_clients == 0 || self.max_clients > MAX_ALLOWED_CLIENTS {
            return Err(format!(
                "--max-clients must be in 1..={MAX_ALLOWED_CLIENTS}, got {}",
                self.max_clients
            ));
        }
        if !(MIN_IO_TIMEOUT_MS..=MAX_IO_TIMEOUT_MS).contains(&self.io_timeout_ms) {
            return Err(format!(
                "--io-timeout-ms must be in {MIN_IO_TIMEOUT_MS}..={MAX_IO_TIMEOUT_MS}, got {}",
                self.io_timeout_ms
            ));
        }
        Ok(())
    }

    fn socket_path(&self) -> Result<String, String> {
        validate_socket_path(&self.runtime_dir, &self.socket_name)
    }

    fn io_timeout(&self) -> Duration {
        Duration::from_millis(self.io_timeout_ms)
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

fn is_valid_socket_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SOCKET_NAME_BYTES {
        return false;
    }
    if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut depth = 0usize;
    for part in name.split('/') {
        depth += 1;
        if depth > MAX_SOCKET_NAME_DEPTH {
            return false;
        }
        let pb = part.as_bytes();
        if pb.is_empty() || pb[0] == b'.' || pb[0] == b'-' {
            return false;
        }
        if !pb
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
        {
            return false;
        }
    }
    true
}

fn validate_runtime_dir(runtime_dir: &str) -> Result<(), String> {
    if runtime_dir.is_empty()
        || runtime_dir == "/"
        || !runtime_dir.starts_with('/')
        || runtime_dir.contains("..")
        || runtime_dir.contains("//")
        || runtime_dir.contains("/./")
        || runtime_dir.ends_with("/.")
        || runtime_dir.ends_with('/')
    {
        return Err(format!("invalid runtime directory: {runtime_dir}"));
    }
    if !runtime_dir
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'_' || b == b'.' || b == b'-')
    {
        return Err(format!(
            "runtime directory contains disallowed character: {runtime_dir}"
        ));
    }
    let dir_bytes = runtime_dir.as_bytes();
    for prefix in BLOCKED_RUNTIME_PREFIXES {
        let pb = prefix.as_bytes();
        if dir_bytes.len() >= pb.len()
            && dir_bytes[..pb.len()].eq_ignore_ascii_case(pb)
            && (dir_bytes.len() == pb.len() || dir_bytes[pb.len()] == b'/')
        {
            return Err(format!("runtime directory prefix is blocked: {prefix}"));
        }
    }
    Ok(())
}

fn validate_socket_path(runtime_dir: &str, socket_name: &str) -> Result<String, String> {
    if !is_valid_socket_name(socket_name) {
        return Err(format!("invalid socket name: {socket_name}"));
    }
    validate_runtime_dir(runtime_dir)?;
    let total_len = runtime_dir
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(socket_name.len()))
        .ok_or_else(|| "socket path length overflow".to_owned())?;
    if total_len > MAX_SOCKET_PATH_BYTES {
        return Err(format!(
            "socket path exceeds {MAX_SOCKET_PATH_BYTES} bytes: {total_len}"
        ));
    }
    let mut path = String::with_capacity(total_len);
    path.push_str(runtime_dir);
    path.push('/');
    path.push_str(socket_name);
    Ok(path)
}

fn ensure_dir_no_symlink(path: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "refusing symlink in runtime path: {}",
                                cur.display()
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "runtime path component is not a directory: {}",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        DirBuilder::new()
                            .mode(SOCKET_DIR_MODE)
                            .create(&cur)
                            .map_err(|err| {
                                format!("failed to create directory {}: {err}", cur.display())
                            })?;
                        let meta = fs::symlink_metadata(&cur).map_err(|err| {
                            format!("failed to stat directory {}: {err}", cur.display())
                        })?;
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            return Err(format!(
                                "created path is not a real directory: {}",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(format!("failed to stat {}: {e}", cur.display()));
                    }
                }
            }
            other => {
                return Err(format!(
                    "disallowed path component {other:?} in {}",
                    path.display()
                ));
            }
        }
    }
    verify_socket_parent(path)
}

fn ensure_socket_parent_relpath(runtime_dir: &Path, socket_name: &str) -> Result<PathBuf, String> {
    if !is_valid_socket_name(socket_name) {
        return Err(format!("invalid socket name: {socket_name}"));
    }
    verify_socket_parent(runtime_dir)?;
    let mut cur = runtime_dir.to_path_buf();
    let parts: Vec<&str> = socket_name.split('/').collect();
    for seg in &parts[..parts.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "socket subdirectory is not a real directory: {}",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                DirBuilder::new()
                    .mode(SOCKET_DIR_MODE)
                    .create(&cur)
                    .map_err(|err| {
                        format!("failed to create socket subdir {}: {err}", cur.display())
                    })?;
                let meta = fs::symlink_metadata(&cur).map_err(|err| {
                    format!("failed to stat socket subdir {}: {err}", cur.display())
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "created socket subdir is not a real directory: {}",
                        cur.display()
                    ));
                }
            }
            Err(e) => return Err(format!("failed to stat {}: {e}", cur.display())),
        }
        verify_socket_parent(&cur)?;
    }
    cur.push(parts[parts.len() - 1]);
    Ok(cur)
}

fn verify_socket_parent(parent: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("failed to stat socket parent {}: {e}", parent.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("socket parent is a symlink: {}", parent.display()));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "socket parent is not a directory: {}",
            parent.display()
        ));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o007) != 0 {
        return Err(format!(
            "socket parent {} must not grant world permissions (mode {:04o})",
            parent.display(),
            mode & 0o7777
        ));
    }
    Ok(())
}

fn bind_unix_socket(socket_path: &Path) -> Result<UnixListener, String> {
    let raw_len = socket_path.as_os_str().as_bytes().len();
    if raw_len == 0 || raw_len > MAX_SOCKET_PATH_BYTES {
        return Err(format!(
            "socket path length {raw_len} exceeds 1..={MAX_SOCKET_PATH_BYTES}"
        ));
    }
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("socket path has no parent: {}", socket_path.display()))?;
    verify_socket_parent(parent)?;

    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink at socket path: {}",
                    socket_path.display()
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing non-socket at socket path: {}",
                    socket_path.display()
                ));
            }
            fs::remove_file(socket_path).map_err(|e| {
                format!(
                    "failed to remove stale socket {}: {e}",
                    socket_path.display()
                )
            })?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to stat socket path {}: {e}",
                socket_path.display()
            ));
        }
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed to bind socket {}: {e}", socket_path.display()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(SOCKET_FILE_MODE)).map_err(
        |e| {
            let _ = cleanup_socket(socket_path);
            format!(
                "failed to set permissions on {}: {e}",
                socket_path.display()
            )
        },
    )?;
    Ok(listener)
}

fn cleanup_socket(socket_path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(socket_path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_socket() => {
            fs::remove_file(socket_path)
                .map_err(|e| format!("failed to remove socket {}: {e}", socket_path.display()))
        }
        Ok(_) | Err(_) => Ok(()),
    }
}

struct SocketCleanupGuard<'a>(&'a Path);

impl Drop for SocketCleanupGuard<'_> {
    fn drop(&mut self) {
        let _ = cleanup_socket(self.0);
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct SharedDevices {
    sinks: Vec<PulseDeviceInfo>,
    sources: Vec<PulseDeviceInfo>,
}

impl SharedDevices {
    fn with_defaults() -> Self {
        let mut init = PulseServerState::new();
        let _ = init.register_sink(DEFAULT_SINK_NAME);
        let _ = init.register_source(DEFAULT_SOURCE_NAME);
        Self {
            sinks: init.sinks().to_vec(),
            sources: init.sources().to_vec(),
        }
    }

    fn seed_client_state(&self) -> PulseServerState {
        let mut state = PulseServerState::new();
        for sink in &self.sinks {
            let _ = state.register_sink(&sink.name);
        }
        for source in &self.sources {
            let _ = state.register_source(&source.name);
        }
        state
    }

    fn set_sink_volume(&mut self, sink_id: u32, volume: u32) {
        if let Some(sink) = self.sinks.iter_mut().find(|s| s.id == sink_id) {
            sink.volume = volume;
        }
    }

    fn set_sink_mute(&mut self, sink_id: u32, muted: bool) {
        if let Some(sink) = self.sinks.iter_mut().find(|s| s.id == sink_id) {
            sink.muted = muted;
        }
    }
}

struct SharedServer {
    devices: Mutex<SharedDevices>,
    active_clients: AtomicUsize,
    max_clients: usize,
    latch: AtomicPulseLatch,
}

impl SharedServer {
    fn new(max_clients: usize) -> Self {
        Self {
            devices: Mutex::new(SharedDevices::with_defaults()),
            active_clients: AtomicUsize::new(0),
            max_clients,
            latch: AtomicPulseLatch::new(),
        }
    }

    fn try_acquire_slot(self: &Arc<Self>) -> Option<ClientSlotGuard> {
        let mut cur = self.active_clients.load(Ordering::Acquire);
        loop {
            if cur >= self.max_clients {
                return None;
            }
            match self.active_clients.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ClientSlotGuard {
                        server: Arc::clone(self),
                    });
                }
                Err(obs) => cur = obs,
            }
        }
    }
}

struct ClientSlotGuard {
    server: Arc<SharedServer>,
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.server.active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

fn pulse_error_code(err: PulseError) -> u32 {
    match err {
        PulseError::Truncated => 1,
        PulseError::BufferTooSmall => 2,
        PulseError::InvalidLength => 3,
        PulseError::InvalidTag => 4,
        PulseError::InvalidString => 5,
        PulseError::TagstructTooLarge => 6,
        PulseError::UnsupportedCommand => 7,
        PulseError::CapacityExceeded => 8,
        PulseError::NotFound => 9,
        PulseError::VolumeOutOfRange => 10,
        PulseError::Unauthenticated => 11,
    }
}

fn pulse_error_name(err: PulseError) -> &'static str {
    match err {
        PulseError::Truncated => "truncated",
        PulseError::BufferTooSmall => "buffer_too_small",
        PulseError::InvalidLength => "invalid_length",
        PulseError::InvalidTag => "invalid_tag",
        PulseError::InvalidString => "invalid_string",
        PulseError::TagstructTooLarge => "tagstruct_too_large",
        PulseError::UnsupportedCommand => "unsupported_command",
        PulseError::CapacityExceeded => "capacity_exceeded",
        PulseError::NotFound => "not_found",
        PulseError::VolumeOutOfRange => "volume_out_of_range",
        PulseError::Unauthenticated => "unauthenticated",
    }
}

fn read_u32_tag(reader: &mut TagReader<'_>) -> Result<u32, PulseError> {
    match reader.read_next()? {
        TagValue::U32(v) => Ok(v),
        _ => Err(PulseError::InvalidTag),
    }
}

fn read_bool_tag(reader: &mut TagReader<'_>) -> Result<bool, PulseError> {
    match reader.read_next()? {
        TagValue::Bool(v) => Ok(v),
        _ => Err(PulseError::InvalidTag),
    }
}

fn read_string_tag<'a>(reader: &mut TagReader<'a>) -> Result<&'a str, PulseError> {
    match reader.read_next()? {
        TagValue::String(s) => Ok(s),
        _ => Err(PulseError::InvalidTag),
    }
}

fn decode_command(payload: &[u8]) -> Result<(u32, PulseCommand), (u32, PulseError)> {
    let mut reader = TagReader::new(payload).map_err(|e| (0, e))?;
    let opcode = read_u32_tag(&mut reader).map_err(|e| (0, e))?;
    let req_tag = read_u32_tag(&mut reader).map_err(|e| (0, e))?;

    let cmd = match opcode {
        PA_COMMAND_AUTH => {
            let version = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::Auth { version }
        }
        PA_COMMAND_SET_CLIENT_NAME => {
            let name = read_string_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::SetClientName {
                name: name.to_owned(),
            }
        }
        PA_COMMAND_GET_SERVER_INFO => PulseCommand::GetServerInfo,
        PA_COMMAND_GET_SINK_INFO_LIST => PulseCommand::GetSinkInfoList,
        PA_COMMAND_GET_SOURCE_INFO_LIST => PulseCommand::GetSourceInfoList,
        PA_COMMAND_CREATE_PLAYBACK_STREAM => {
            let sink_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::CreatePlaybackStream { sink_id }
        }
        PA_COMMAND_DELETE_PLAYBACK_STREAM => {
            let stream_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::DeletePlaybackStream { stream_id }
        }
        PA_COMMAND_CREATE_RECORD_STREAM => {
            let source_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::CreateRecordStream { source_id }
        }
        PA_COMMAND_DELETE_RECORD_STREAM => {
            let stream_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::DeleteRecordStream { stream_id }
        }
        PA_COMMAND_CORK_PLAYBACK_STREAM => {
            let stream_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            let corked = read_bool_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::CorkPlaybackStream { stream_id, corked }
        }
        PA_COMMAND_FLUSH_PLAYBACK_STREAM => {
            let stream_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::FlushPlaybackStream { stream_id }
        }
        PA_COMMAND_DRAIN_PLAYBACK_STREAM => {
            let stream_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::DrainPlaybackStream { stream_id }
        }
        PA_COMMAND_SET_SINK_VOLUME => {
            let sink_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            let volume = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::SetSinkVolume { sink_id, volume }
        }
        PA_COMMAND_SET_SINK_MUTE => {
            let sink_id = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            let muted = read_bool_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::SetSinkMute { sink_id, muted }
        }
        PA_COMMAND_SUBSCRIBE => {
            let mask = read_u32_tag(&mut reader).map_err(|e| (req_tag, e))?;
            PulseCommand::Subscribe { mask }
        }
        _ => return Err((req_tag, PulseError::UnsupportedCommand)),
    };

    if reader.remaining() != 0 {
        return Err((req_tag, PulseError::InvalidTag));
    }
    Ok((req_tag, cmd))
}

fn encode_error_reply(req_tag: u32, err: PulseError, out: &mut [u8]) -> Result<usize, PulseError> {
    let mut writer = TagWriter::new(out);
    writer.write_u32(PA_COMMAND_ERROR)?;
    writer.write_u32(req_tag)?;
    writer.write_u32(pulse_error_code(err))?;
    writer.write_string(pulse_error_name(err))?;
    Ok(writer.len())
}

fn encode_reply(
    req_tag: u32,
    reply: &PulseReply,
    devices: &SharedDevices,
    out: &mut [u8],
) -> Result<usize, PulseError> {
    let mut writer = TagWriter::new(out);
    writer.write_u32(PA_COMMAND_REPLY)?;
    writer.write_u32(req_tag)?;
    match *reply {
        PulseReply::Ack => {}
        PulseReply::AuthOk { version } => {
            writer.write_u32(version)?;
        }
        PulseReply::StreamCreated { stream_id } => {
            writer.write_u32(stream_id)?;
        }
        PulseReply::ServerInfo {
            protocol_version, ..
        } => {
            let default_sink = devices.sinks.first().map_or("", |sink| sink.name.as_str());
            let default_source = devices
                .sources
                .first()
                .map_or("", |source| source.name.as_str());
            writer.write_u32(protocol_version)?;
            writer.write_u32(devices.sinks.len() as u32)?;
            writer.write_u32(devices.sources.len() as u32)?;
            writer.write_string(DEFAULT_SERVER_NAME)?;
            writer.write_string(DEFAULT_SERVER_VERSION)?;
            writer.write_string(default_sink)?;
            writer.write_string(default_source)?;
        }
        PulseReply::SinkCount(_) => {
            writer.write_u32(devices.sinks.len() as u32)?;
            for sink in &devices.sinks {
                writer.write_u32(sink.id)?;
                writer.write_string(&sink.name)?;
                writer.write_u32(sink.volume)?;
                writer.write_bool(sink.muted)?;
            }
        }
        PulseReply::SourceCount(_) => {
            writer.write_u32(devices.sources.len() as u32)?;
            for source in &devices.sources {
                writer.write_u32(source.id)?;
                writer.write_string(&source.name)?;
                writer.write_u32(source.volume)?;
                writer.write_bool(source.muted)?;
            }
        }
    }
    Ok(writer.len())
}

fn write_packet(stream: &mut UnixStream, payload: &[u8]) -> Result<(), String> {
    let length =
        u32::try_from(payload.len()).map_err(|_| "reply payload length overflow".to_owned())?;
    let header = FrameHeader {
        length,
        channel: PA_DEFAULT_CHANNEL,
        offset_hi: 0,
        offset_lo: 0,
        flags: 0,
    };
    let mut hdr_buf = [0u8; PA_NATIVE_DESCRIPTOR_BYTES];
    encode_frame_header(&header, &mut hdr_buf)
        .map_err(|e| format!("reply header encode failed: {e:?}"))?;
    stream
        .write_all(&hdr_buf)
        .map_err(|e| format!("reply header write failed: {e}"))?;
    stream
        .write_all(payload)
        .map_err(|e| format!("reply payload write failed: {e}"))?;
    Ok(())
}

fn handle_client_stream(
    stream: &mut UnixStream,
    shared: &SharedServer,
    io_timeout: Duration,
) -> Result<u64, String> {
    stream
        .set_read_timeout(Some(io_timeout))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(io_timeout))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let mut state = lock_unpoisoned(&shared.devices).seed_client_state();
    let mut hdr_buf = [0u8; PA_NATIVE_DESCRIPTOR_BYTES];
    let mut req_buf = vec![0u8; PA_MAX_TAGSTRUCT_BYTES];
    let mut resp_buf = vec![0u8; PA_MAX_TAGSTRUCT_BYTES];
    let mut frames_handled = 0u64;

    loop {
        match stream.read_exact(&mut hdr_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err("client header read timed out".to_owned());
            }
            Err(e) => return Err(format!("header read failed: {e}")),
        }

        let hdr = decode_frame_header(&hdr_buf).map_err(|e| format!("invalid header: {e:?}"))?;
        if hdr.channel != PA_DEFAULT_CHANNEL {
            return Err(format!("unsupported channel: {}", hdr.channel));
        }
        let payload_len = hdr.length as usize;
        if payload_len > PA_MAX_TAGSTRUCT_BYTES {
            return Err(format!(
                "command tagstruct exceeds {PA_MAX_TAGSTRUCT_BYTES} bytes: {payload_len}"
            ));
        }

        stream
            .read_exact(&mut req_buf[..payload_len])
            .map_err(|e| format!("payload read failed: {e}"))?;

        let (req_tag, cmd) = match decode_command(&req_buf[..payload_len]) {
            Ok(decoded) => decoded,
            Err((tag, err)) => {
                let err_len = encode_error_reply(tag, err, &mut resp_buf)
                    .map_err(|e| format!("error reply encode failed: {e:?}"))?;
                let _ = write_packet(stream, &resp_buf[..err_len]);
                return Err(format!("malformed command tagstruct: {err:?}"));
            }
        };

        let sink_update = match &cmd {
            PulseCommand::SetSinkVolume { sink_id, volume } => {
                Some((*sink_id, Some(*volume), None))
            }
            PulseCommand::SetSinkMute { sink_id, muted } => Some((*sink_id, None, Some(*muted))),
            _ => None,
        };

        let resp_len = match state.dispatch_command(cmd) {
            Ok(reply) => {
                let mut devices = lock_unpoisoned(&shared.devices);
                if let Some((sink_id, volume, muted)) = sink_update {
                    if let Some(v) = volume {
                        devices.set_sink_volume(sink_id, v);
                    }
                    if let Some(m) = muted {
                        devices.set_sink_mute(sink_id, m);
                    }
                }
                encode_reply(req_tag, &reply, &devices, &mut resp_buf)
                    .map_err(|e| format!("reply encode failed: {e:?}"))?
            }
            Err(err) => encode_error_reply(req_tag, err, &mut resp_buf)
                .map_err(|e| format!("error reply encode failed: {e:?}"))?,
        };

        write_packet(stream, &resp_buf[..resp_len])?;
        shared.latch.advance_epoch();
        frames_handled = frames_handled.saturating_add(1);
    }

    Ok(frames_handled)
}

fn serve_listener(
    listener: UnixListener,
    io_timeout: Duration,
    shared: Arc<SharedServer>,
    max_accepts: Option<u64>,
) -> Result<(), String> {
    let mut accepted = 0u64;
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    let mut accept_err = None;

    for incoming in listener.incoming() {
        workers.retain(|handle| !handle.is_finished());
        match incoming {
            Ok(mut stream) => {
                let Some(slot) = shared.try_acquire_slot() else {
                    eprintln!(
                        "{DEFAULT_SERVER_NAME}: client limit reached ({}), dropping connection",
                        shared.max_clients
                    );
                    drop(stream);
                    accepted = accepted.saturating_add(1);
                    if max_accepts.is_some_and(|limit| accepted >= limit) {
                        break;
                    }
                    continue;
                };
                let server = Arc::clone(&shared);
                match thread::Builder::new()
                    .name("pw-pulse-client".to_owned())
                    .spawn(move || {
                        let _slot = slot;
                        if let Err(err) = handle_client_stream(&mut stream, &server, io_timeout) {
                            eprintln!("{DEFAULT_SERVER_NAME}: client error: {err}");
                        }
                    }) {
                    Ok(handle) => workers.push(handle),
                    Err(err) => {
                        eprintln!("{DEFAULT_SERVER_NAME}: failed to spawn client worker: {err}");
                    }
                }
            }
            Err(err) => {
                shared.latch.latch_fault();
                accept_err = Some(format!("accept failed: {err}"));
                break;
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

    match accept_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn run_daemon(cfg: &DaemonConfig) -> Result<(), String> {
    let socket_path = cfg.socket_path()?;
    if cfg.check_config {
        println!(
            "{DEFAULT_SERVER_NAME}: CONFIG_OK socket={socket_path} max_clients={} io_timeout_ms={} max_volume={PA_MAX_VOLUME}",
            cfg.max_clients, cfg.io_timeout_ms
        );
        return Ok(());
    }

    let runtime_dir = Path::new(&cfg.runtime_dir);
    ensure_dir_no_symlink(runtime_dir)?;
    let full_socket = ensure_socket_parent_relpath(runtime_dir, &cfg.socket_name)?;
    let listener = bind_unix_socket(&full_socket)?;
    let _guard = SocketCleanupGuard(&full_socket);
    let shared = Arc::new(SharedServer::new(cfg.max_clients));
    serve_listener(listener, cfg.io_timeout(), shared, cfg.max_accepts)
}

fn main() -> ExitCode {
    let cfg = match DaemonConfig::from_env_and_args(|k| env::var(k).ok(), env::args().skip(1)) {
        Ok(CliAction::Run(cfg)) => cfg,
        Ok(CliAction::ExitMessage(msg)) => {
            println!("{msg}");
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("{DEFAULT_SERVER_NAME}: {msg}");
            return ExitCode::from(2);
        }
    };
    match run_daemon(&cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{DEFAULT_SERVER_NAME}: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicU64;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!("epwp-{label}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn send_packet(stream: &mut UnixStream, payload: &[u8]) {
        write_packet(stream, payload).expect("send packet");
    }

    fn recv_packet(stream: &mut UnixStream) -> Vec<u8> {
        let mut hdr_buf = [0u8; PA_NATIVE_DESCRIPTOR_BYTES];
        stream.read_exact(&mut hdr_buf).expect("read reply header");
        let hdr = decode_frame_header(&hdr_buf).expect("decode reply header");
        assert_eq!(hdr.channel, PA_DEFAULT_CHANNEL);
        let mut payload = vec![0u8; hdr.length as usize];
        stream.read_exact(&mut payload).expect("read reply payload");
        payload
    }

    fn send_cmd_no_args(stream: &mut UnixStream, opcode: u32, tag: u32) -> Vec<u8> {
        let mut buf = [0u8; 32];
        let mut w = TagWriter::new(&mut buf);
        w.write_u32(opcode).expect("op");
        w.write_u32(tag).expect("tag");
        let len = w.len();
        send_packet(stream, &buf[..len]);
        recv_packet(stream)
    }

    fn send_cmd_u32(stream: &mut UnixStream, opcode: u32, tag: u32, value: u32) -> Vec<u8> {
        let mut buf = [0u8; 32];
        let mut w = TagWriter::new(&mut buf);
        w.write_u32(opcode).expect("op");
        w.write_u32(tag).expect("tag");
        w.write_u32(value).expect("val");
        let len = w.len();
        send_packet(stream, &buf[..len]);
        recv_packet(stream)
    }

    fn send_cmd_str(stream: &mut UnixStream, opcode: u32, tag: u32, value: &str) -> Vec<u8> {
        let mut buf = [0u8; 128];
        let mut w = TagWriter::new(&mut buf);
        w.write_u32(opcode).expect("op");
        w.write_u32(tag).expect("tag");
        w.write_string(value).expect("str");
        let len = w.len();
        send_packet(stream, &buf[..len]);
        recv_packet(stream)
    }

    fn send_cmd_u32_u32(stream: &mut UnixStream, opcode: u32, tag: u32, a: u32, b: u32) -> Vec<u8> {
        let mut buf = [0u8; 32];
        let mut w = TagWriter::new(&mut buf);
        w.write_u32(opcode).expect("op");
        w.write_u32(tag).expect("tag");
        w.write_u32(a).expect("a");
        w.write_u32(b).expect("b");
        let len = w.len();
        send_packet(stream, &buf[..len]);
        recv_packet(stream)
    }

    fn send_cmd_u32_bool(
        stream: &mut UnixStream,
        opcode: u32,
        tag: u32,
        a: u32,
        b: bool,
    ) -> Vec<u8> {
        let mut buf = [0u8; 32];
        let mut w = TagWriter::new(&mut buf);
        w.write_u32(opcode).expect("op");
        w.write_u32(tag).expect("tag");
        w.write_u32(a).expect("a");
        w.write_bool(b).expect("b");
        let len = w.len();
        send_packet(stream, &buf[..len]);
        recv_packet(stream)
    }

    fn expect_reply_header(payload: &[u8], expected_tag: u32) -> TagReader<'_> {
        let mut r = TagReader::new(payload).expect("tagreader");
        assert_eq!(read_u32_tag(&mut r), Ok(PA_COMMAND_REPLY));
        assert_eq!(read_u32_tag(&mut r), Ok(expected_tag));
        r
    }

    fn expect_error(payload: &[u8], expected_tag: u32, expected_err: PulseError) {
        let mut r = TagReader::new(payload).expect("tagreader");
        assert_eq!(read_u32_tag(&mut r), Ok(PA_COMMAND_ERROR));
        assert_eq!(read_u32_tag(&mut r), Ok(expected_tag));
        assert_eq!(read_u32_tag(&mut r), Ok(pulse_error_code(expected_err)));
        assert_eq!(read_string_tag(&mut r), Ok(pulse_error_name(expected_err)));
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn config_validates_paths_limits_and_check_config() {
        let action = DaemonConfig::from_env_and_args(|_| None, ["--check-config".to_owned()])
            .expect("default config");
        let CliAction::Run(cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(
            cfg.socket_path().as_deref(),
            Ok("/run/elysian-pipewire/pulse/native")
        );
        assert!(run_daemon(&cfg).is_ok());

        for bad_dir in [
            "/tmp/pw",
            "/TMP/pw",
            "/var/tmp/pw",
            "/home/user",
            "/root/pw",
            "/nix/store/abc",
            "/etc/pw",
            "/dev",
            "/run/../etc",
            "/run/pw/",
            "relative/dir",
        ] {
            assert!(
                validate_socket_path(bad_dir, "pulse/native").is_err(),
                "expected rejection for {bad_dir}"
            );
        }

        for bad_name in ["", "/abs", "a/", "a//b", "../evil", ".hidden", "-dash"] {
            assert!(
                validate_socket_path("/run/elysian-pipewire", bad_name).is_err(),
                "expected rejection for {bad_name}"
            );
        }

        let long_dir = format!("/run/{}", "a".repeat(100));
        assert!(validate_socket_path(&long_dir, "pulse/native").is_err());

        for bad_args in [
            vec!["--max-accepts", "0"],
            vec!["--max-clients", "0"],
            vec!["--max-clients", "65"],
            vec!["--io-timeout-ms", "10"],
            vec!["--io-timeout-ms", "70000"],
        ] {
            assert!(
                DaemonConfig::from_env_and_args(|_| None, bad_args.into_iter().map(str::to_owned))
                    .is_err()
            );
        }
    }

    #[test]
    fn bind_unix_socket_hardening_rejects_symlinks_files_and_world_dirs() {
        let dir = TempDir::new("hard");
        let sock = dir.path.join("native");
        let target = dir.path.join("target");
        fs::write(&target, b"not-a-socket").expect("write target");

        // Regular file must be rejected.
        assert!(bind_unix_socket(&target).is_err());

        // Symlink must be rejected.
        symlink(&target, &sock).expect("create symlink");
        assert!(bind_unix_socket(&sock).is_err());
        fs::remove_file(&sock).expect("remove symlink");

        // World-accessible parent must be rejected.
        fs::set_permissions(&dir.path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(bind_unix_socket(&sock).is_err());
        fs::set_permissions(&dir.path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // Valid bind sets 0660 and replaces a stale socket safely.
        let listener = bind_unix_socket(&sock).expect("bind socket");
        let meta = fs::symlink_metadata(&sock).expect("stat socket");
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, SOCKET_FILE_MODE);
        drop(listener);

        let listener2 = bind_unix_socket(&sock).expect("rebind stale socket");
        drop(listener2);
        cleanup_socket(&sock).expect("cleanup socket");
        assert!(!sock.exists());
    }

    #[test]
    fn full_pulse_protocol_lifecycle_over_unix_socket() {
        let dir = TempDir::new("life");
        let sock = ensure_socket_parent_relpath(&dir.path, DEFAULT_SOCKET_NAME)
            .expect("create pulse subdir");
        let listener = bind_unix_socket(&sock).expect("bind");
        let shared = Arc::new(SharedServer::new(4));
        let server_shared = Arc::clone(&shared);
        let server = thread::spawn(move || {
            serve_listener(listener, Duration::from_secs(2), server_shared, Some(1))
        });

        let mut client = UnixStream::connect(&sock).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");

        // Unauthenticated query fails closed.
        let resp = send_cmd_no_args(&mut client, PA_COMMAND_GET_SERVER_INFO, 1);
        expect_error(&resp, 1, PulseError::Unauthenticated);

        // AUTH + SET_CLIENT_NAME
        let resp = send_cmd_u32(&mut client, PA_COMMAND_AUTH, 2, 35);
        let mut r = expect_reply_header(&resp, 2);
        assert_eq!(read_u32_tag(&mut r), Ok(35));
        assert_eq!(r.remaining(), 0);

        let resp = send_cmd_str(&mut client, PA_COMMAND_SET_CLIENT_NAME, 3, "pactl");
        let r = expect_reply_header(&resp, 3);
        assert_eq!(r.remaining(), 0);

        // GET_SERVER_INFO
        let resp = send_cmd_no_args(&mut client, PA_COMMAND_GET_SERVER_INFO, 4);
        let mut r = expect_reply_header(&resp, 4);
        assert_eq!(read_u32_tag(&mut r), Ok(35));
        assert_eq!(read_u32_tag(&mut r), Ok(1));
        assert_eq!(read_u32_tag(&mut r), Ok(1));
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SERVER_NAME));
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SERVER_VERSION));
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SINK_NAME));
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SOURCE_NAME));
        assert_eq!(r.remaining(), 0);

        // GET_SINK_INFO_LIST + GET_SOURCE_INFO_LIST
        let resp = send_cmd_no_args(&mut client, PA_COMMAND_GET_SINK_INFO_LIST, 5);
        let mut r = expect_reply_header(&resp, 5);
        assert_eq!(read_u32_tag(&mut r), Ok(1));
        let sink_id = read_u32_tag(&mut r).expect("sink id");
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SINK_NAME));
        assert_eq!(read_u32_tag(&mut r), Ok(PA_MAX_VOLUME));
        assert_eq!(read_bool_tag(&mut r), Ok(false));
        assert_eq!(r.remaining(), 0);

        let resp = send_cmd_no_args(&mut client, PA_COMMAND_GET_SOURCE_INFO_LIST, 6);
        let mut r = expect_reply_header(&resp, 6);
        assert_eq!(read_u32_tag(&mut r), Ok(1));
        let source_id = read_u32_tag(&mut r).expect("source id");
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SOURCE_NAME));
        assert_eq!(read_u32_tag(&mut r), Ok(PA_MAX_VOLUME));
        assert_eq!(read_bool_tag(&mut r), Ok(false));
        assert_eq!(r.remaining(), 0);

        // SET_SINK_VOLUME bounds + update + SET_SINK_MUTE
        let resp = send_cmd_u32_u32(
            &mut client,
            PA_COMMAND_SET_SINK_VOLUME,
            7,
            sink_id,
            PA_MAX_VOLUME + 1,
        );
        expect_error(&resp, 7, PulseError::VolumeOutOfRange);

        let resp = send_cmd_u32_u32(&mut client, PA_COMMAND_SET_SINK_VOLUME, 8, sink_id, 32_768);
        assert_eq!(expect_reply_header(&resp, 8).remaining(), 0);

        let resp = send_cmd_u32_bool(&mut client, PA_COMMAND_SET_SINK_MUTE, 9, sink_id, true);
        assert_eq!(expect_reply_header(&resp, 9).remaining(), 0);

        let resp = send_cmd_no_args(&mut client, PA_COMMAND_GET_SINK_INFO_LIST, 10);
        let mut r = expect_reply_header(&resp, 10);
        assert_eq!(read_u32_tag(&mut r), Ok(1));
        assert_eq!(read_u32_tag(&mut r), Ok(sink_id));
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SINK_NAME));
        assert_eq!(read_u32_tag(&mut r), Ok(32_768));
        assert_eq!(read_bool_tag(&mut r), Ok(true));

        // SUBSCRIBE
        let resp = send_cmd_u32(&mut client, PA_COMMAND_SUBSCRIBE, 11, 0x0001_0001);
        assert_eq!(expect_reply_header(&resp, 11).remaining(), 0);

        // Playback and record stream lifecycle
        let resp = send_cmd_u32(&mut client, PA_COMMAND_CREATE_PLAYBACK_STREAM, 12, sink_id);
        let mut r = expect_reply_header(&resp, 12);
        let pb_id = read_u32_tag(&mut r).expect("playback stream id");
        assert_eq!(r.remaining(), 0);

        let resp = send_cmd_u32_bool(
            &mut client,
            PA_COMMAND_CORK_PLAYBACK_STREAM,
            13,
            pb_id,
            true,
        );
        assert_eq!(expect_reply_header(&resp, 13).remaining(), 0);

        let resp = send_cmd_u32(&mut client, PA_COMMAND_FLUSH_PLAYBACK_STREAM, 14, pb_id);
        assert_eq!(expect_reply_header(&resp, 14).remaining(), 0);

        let resp = send_cmd_u32(&mut client, PA_COMMAND_DRAIN_PLAYBACK_STREAM, 15, pb_id);
        assert_eq!(expect_reply_header(&resp, 15).remaining(), 0);

        let resp = send_cmd_u32(&mut client, PA_COMMAND_DELETE_PLAYBACK_STREAM, 16, pb_id);
        assert_eq!(expect_reply_header(&resp, 16).remaining(), 0);

        let resp = send_cmd_u32(&mut client, PA_COMMAND_CREATE_RECORD_STREAM, 17, source_id);
        let mut r = expect_reply_header(&resp, 17);
        let rec_id = read_u32_tag(&mut r).expect("record stream id");
        assert_eq!(r.remaining(), 0);

        let resp = send_cmd_u32(&mut client, PA_COMMAND_DELETE_RECORD_STREAM, 18, rec_id);
        assert_eq!(expect_reply_header(&resp, 18).remaining(), 0);

        client.shutdown(Shutdown::Both).expect("shutdown");
        assert!(server.join().expect("join").is_ok());
        assert!(shared.latch.snapshot().0 >= 18);
        assert!(!shared.latch.snapshot().1);
        cleanup_socket(&sock).expect("cleanup");
    }

    #[test]
    fn malformed_tagstruct_and_bad_headers_fail_closed() {
        let shared = Arc::new(SharedServer::new(4));

        // Invalid tag byte returns InvalidTag error and closes stream.
        let (mut c1, mut s1) = UnixStream::pair().expect("pair");
        let shared1 = Arc::clone(&shared);
        let h1 =
            thread::spawn(move || handle_client_stream(&mut s1, &shared1, Duration::from_secs(1)));
        send_packet(&mut c1, &[0xFF]);
        let resp = recv_packet(&mut c1);
        expect_error(&resp, 0, PulseError::InvalidTag);
        assert!(h1.join().expect("join").is_err());

        // Trailing unexpected bytes after GET_SERVER_INFO.
        let (mut c2, mut s2) = UnixStream::pair().expect("pair");
        let shared2 = Arc::clone(&shared);
        let h2 =
            thread::spawn(move || handle_client_stream(&mut s2, &shared2, Duration::from_secs(1)));
        let mut buf = [0u8; 32];
        let mut w = TagWriter::new(&mut buf);
        w.write_u32(PA_COMMAND_GET_SERVER_INFO).expect("op");
        w.write_u32(42).expect("tag");
        w.write_bool(true).expect("extra");
        let len = w.len();
        send_packet(&mut c2, &buf[..len]);
        let resp = recv_packet(&mut c2);
        expect_error(&resp, 42, PulseError::InvalidTag);
        assert!(h2.join().expect("join").is_err());

        // Unknown opcode returns UnsupportedCommand.
        let (mut c3, mut s3) = UnixStream::pair().expect("pair");
        let shared3 = Arc::clone(&shared);
        let h3 =
            thread::spawn(move || handle_client_stream(&mut s3, &shared3, Duration::from_secs(1)));
        let resp = send_cmd_no_args(&mut c3, 999, 77);
        expect_error(&resp, 77, PulseError::UnsupportedCommand);
        assert!(h3.join().expect("join").is_err());

        // Header claiming payload larger than PA_MAX_TAGSTRUCT_BYTES fails without OOM.
        let (mut c4, mut s4) = UnixStream::pair().expect("pair");
        let bad_hdr = FrameHeader {
            length: (PA_MAX_TAGSTRUCT_BYTES as u32) + 1,
            channel: PA_DEFAULT_CHANNEL,
            offset_hi: 0,
            offset_lo: 0,
            flags: 0,
        };
        let mut hdr_buf = [0u8; PA_NATIVE_DESCRIPTOR_BYTES];
        encode_frame_header(&bad_hdr, &mut hdr_buf).expect("encode bad hdr");
        c4.write_all(&hdr_buf).expect("write bad hdr");
        c4.shutdown(Shutdown::Write).expect("shutdown");
        assert!(handle_client_stream(&mut s4, &shared, Duration::from_secs(1)).is_err());

        // Wrong channel is rejected.
        let (mut c5, mut s5) = UnixStream::pair().expect("pair");
        let bad_chan = FrameHeader {
            length: 5,
            channel: 1,
            offset_hi: 0,
            offset_lo: 0,
            flags: 0,
        };
        encode_frame_header(&bad_chan, &mut hdr_buf).expect("encode bad chan");
        c5.write_all(&hdr_buf).expect("write bad chan");
        c5.shutdown(Shutdown::Write).expect("shutdown");
        assert!(handle_client_stream(&mut s5, &shared, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn stalled_client_times_out_without_blocking_second_client() {
        let dir = TempDir::new("stall");
        let sock = dir.path.join("native");
        let listener = bind_unix_socket(&sock).expect("bind");
        let shared = Arc::new(SharedServer::new(2));
        let server_shared = Arc::clone(&shared);
        let server = thread::spawn(move || {
            serve_listener(listener, Duration::from_millis(120), server_shared, Some(2))
        });

        // Client 1 writes only a partial header and stalls.
        let mut stalled = UnixStream::connect(&sock).expect("connect stalled");
        stalled.write_all(&[0, 0, 0, 10]).expect("partial write");

        // Client 2 must still be served immediately.
        let mut healthy = UnixStream::connect(&sock).expect("connect healthy");
        healthy
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let resp = send_cmd_u32(&mut healthy, PA_COMMAND_AUTH, 1, 35);
        let mut r = expect_reply_header(&resp, 1);
        assert_eq!(read_u32_tag(&mut r), Ok(35));
        healthy.shutdown(Shutdown::Both).expect("shutdown healthy");

        // Stalled client times out cleanly so serve_listener terminates.
        assert!(server.join().expect("join").is_ok());
        assert_eq!(shared.active_clients.load(Ordering::Acquire), 0);
        drop(stalled);
        cleanup_socket(&sock).expect("cleanup");
    }

    #[test]
    fn auth_is_per_client_while_device_state_is_shared() {
        let dir = TempDir::new("shared");
        let sock = dir.path.join("native");
        let listener = bind_unix_socket(&sock).expect("bind");
        let shared = Arc::new(SharedServer::new(2));
        let server_shared = Arc::clone(&shared);
        let server = thread::spawn(move || {
            serve_listener(listener, Duration::from_secs(2), server_shared, Some(2))
        });

        let mut c1 = UnixStream::connect(&sock).expect("c1 connect");
        c1.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("to");
        let resp = send_cmd_u32(&mut c1, PA_COMMAND_AUTH, 1, 35);
        assert_eq!(read_u32_tag(&mut expect_reply_header(&resp, 1)), Ok(35));
        let resp = send_cmd_u32_u32(&mut c1, PA_COMMAND_SET_SINK_VOLUME, 2, 1, 20_000);
        assert_eq!(expect_reply_header(&resp, 2).remaining(), 0);
        c1.shutdown(Shutdown::Both).expect("c1 shutdown");

        let mut c2 = UnixStream::connect(&sock).expect("c2 connect");
        c2.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("to");
        let resp = send_cmd_no_args(&mut c2, PA_COMMAND_GET_SINK_INFO_LIST, 3);
        expect_error(&resp, 3, PulseError::Unauthenticated);
        let resp = send_cmd_u32(&mut c2, PA_COMMAND_AUTH, 4, 35);
        assert_eq!(read_u32_tag(&mut expect_reply_header(&resp, 4)), Ok(35));
        let resp = send_cmd_no_args(&mut c2, PA_COMMAND_GET_SINK_INFO_LIST, 5);
        let mut r = expect_reply_header(&resp, 5);
        assert_eq!(read_u32_tag(&mut r), Ok(1));
        assert_eq!(read_u32_tag(&mut r), Ok(1));
        assert_eq!(read_string_tag(&mut r), Ok(DEFAULT_SINK_NAME));
        assert_eq!(read_u32_tag(&mut r), Ok(20_000));
        assert_eq!(read_bool_tag(&mut r), Ok(false));
        c2.shutdown(Shutdown::Both).expect("c2 shutdown");

        assert!(server.join().expect("join").is_ok());
        cleanup_socket(&sock).expect("cleanup");
    }
}
