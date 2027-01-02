//! Hardened Unix domain socket IPC server for `elysian-dm` (`DAB-3663`).

use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth::{
    AuthOutcome, AuthProtocolState, TOKEN_DIGEST_BYTES, UserEntry, constant_time_eq_fixed,
    filter_users, keyed_token_digest, zeroize_bytes,
};
use crate::config::UsersConfig;
use crate::seat::{DEFAULT_VT, SeatManager};
use crate::sessions::{SessionEntry, SessionKind};
use crate::{MAX_AUTH_ATTEMPTS, MAX_SESSIONS, MAX_SOCKET_PATH_BYTES};

/// Maximum single IPC request line length in bytes.
pub const MAX_IPC_LINE_BYTES: usize = 4_096;

/// Maximum simultaneous connected IPC clients.
pub const MAX_CONCURRENT_CLIENTS: usize = 32;

/// Default IPC socket read/write timeout in milliseconds.
pub const DEFAULT_IO_TIMEOUT_MS: u64 = 2_000;

/// Minimum configurable IPC socket timeout in milliseconds.
pub const MIN_IO_TIMEOUT_MS: u64 = 50;

/// Maximum configurable IPC socket timeout in milliseconds.
pub const MAX_IO_TIMEOUT_MS: u64 = 60_000;

const SOCKET_DIR_MODE: u32 = 0o750;
const SOCKET_FILE_MODE: u32 = 0o660;
const MAX_SOCKET_NAME_BYTES: usize = 64;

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

/// Validates a socket basename (`[A-Za-z0-9._-]+`, 1..=64 bytes, no leading `.` or `-`).
#[must_use]
pub fn is_valid_socket_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SOCKET_NAME_BYTES {
        return false;
    }
    if bytes[0] == b'.' || bytes[0] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
}

/// Computes `<dir>/<name>` byte length safely and rejects values above [`MAX_SOCKET_PATH_BYTES`].
#[must_use]
pub const fn checked_socket_path_len(dir_len: usize, name_len: usize) -> Option<usize> {
    if dir_len == 0 || name_len == 0 {
        return None;
    }
    match dir_len.checked_add(1) {
        Some(with_slash) => match with_slash.checked_add(name_len) {
            Some(total) if total <= MAX_SOCKET_PATH_BYTES => Some(total),
            _ => None,
        },
        None => None,
    }
}

/// Validates a runtime directory path against traversal and blocked system/public prefixes.
pub fn validate_runtime_dir(runtime_dir: &str) -> Result<(), String> {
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

/// Validates `runtime_dir` and `socket_name` and returns `<runtime_dir>/<socket_name>`.
pub fn validate_socket_path(runtime_dir: &str, socket_name: &str) -> Result<String, String> {
    if !is_valid_socket_name(socket_name) {
        return Err(format!("invalid socket name: {socket_name}"));
    }
    validate_runtime_dir(runtime_dir)?;
    let total_len = checked_socket_path_len(runtime_dir.len(), socket_name.len())
        .ok_or_else(|| format!("socket path exceeds {MAX_SOCKET_PATH_BYTES} bytes"))?;
    let mut path = String::with_capacity(total_len);
    path.push_str(runtime_dir);
    path.push('/');
    path.push_str(socket_name);
    Ok(path)
}

/// Creates or verifies a runtime directory without following symlinks at any component.
pub fn ensure_dir_no_symlink(path: &Path) -> Result<(), String> {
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
                    Err(e) => return Err(format!("failed to stat {}: {e}", cur.display())),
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

/// Verifies that `parent` is a real non-symlink directory with `mode & 0o007 == 0`.
pub fn verify_socket_parent(parent: &Path) -> Result<(), String> {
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

static NEXT_STAGING_ID: AtomicU64 = AtomicU64::new(1);

struct StagingDirGuard<'a>(&'a Path);

impl Drop for StagingDirGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir(self.0);
    }
}

/// Binds a hardened Unix domain socket after validating parent permissions and
/// rejecting symlinks/non-sockets (`M65-3`).
///
/// Mandatory invariant: `socket_path`'s parent directory must be a non-symlink
/// directory with `mode & 0o007 == 0` (`0750` or `0700`). When the staging path
/// fits within [`MAX_SOCKET_PATH_BYTES`], the socket is bound inside a private
/// `0700` staging directory, chmodded to `0660`, and atomically renamed into
/// place to eliminate the brief pre-`chmod` group-access race window without
/// requiring `unsafe` `umask` calls. If the path is too close to `107` bytes
/// for staging, the parent directory itself must be `0700` (`mode & 0o077 == 0`).
pub fn bind_unix_socket(socket_path: &Path) -> Result<UnixListener, String> {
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

    let stage_name = format!(
        ".s{:x}{:x}",
        std::process::id(),
        NEXT_STAGING_ID.fetch_add(1, Ordering::Relaxed)
    );
    let stage_dir = parent.join(&stage_name);
    let stage_sock = stage_dir.join("s");
    if stage_sock.as_os_str().as_bytes().len() <= MAX_SOCKET_PATH_BYTES {
        DirBuilder::new()
            .mode(0o700)
            .create(&stage_dir)
            .map_err(|e| format!("failed to create staging dir {}: {e}", stage_dir.display()))?;
        let _stage_guard = StagingDirGuard(&stage_dir);
        let listener = UnixListener::bind(&stage_sock)
            .map_err(|e| format!("failed to bind staged socket {}: {e}", stage_sock.display()))?;
        fs::set_permissions(&stage_sock, fs::Permissions::from_mode(SOCKET_FILE_MODE)).map_err(
            |e| {
                let _ = cleanup_socket(&stage_sock);
                format!("failed to set permissions on {}: {e}", stage_sock.display())
            },
        )?;
        if let Ok(meta) = fs::symlink_metadata(socket_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_socket())
        {
            let _ = cleanup_socket(&stage_sock);
            return Err(format!(
                "refusing symlink or non-socket at socket path: {}",
                socket_path.display()
            ));
        }
        fs::rename(&stage_sock, socket_path).map_err(|e| {
            let _ = cleanup_socket(&stage_sock);
            format!(
                "failed to publish socket {} -> {}: {e}",
                stage_sock.display(),
                socket_path.display()
            )
        })?;
        return Ok(listener);
    }

    let parent_mode = fs::symlink_metadata(parent)
        .map_err(|e| format!("failed to stat socket parent {}: {e}", parent.display()))?
        .permissions()
        .mode();
    if (parent_mode & 0o077) != 0 {
        return Err(format!(
            "socket path too close to {MAX_SOCKET_PATH_BYTES}B for staging; parent {} must be 0700 (mode {:04o})",
            parent.display(),
            parent_mode & 0o7777
        ));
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

/// Removes `socket_path` only if it is still a real non-symlink Unix socket.
pub fn cleanup_socket(socket_path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(socket_path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_socket() => {
            fs::remove_file(socket_path)
                .map_err(|e| format!("failed to remove socket {}: {e}", socket_path.display()))
        }
        Ok(_) | Err(_) => Ok(()),
    }
}

/// RAII guard removing the bound Unix socket on exit when it remains a real socket.
pub struct SocketCleanupGuard<'a>(pub &'a Path);

impl Drop for SocketCleanupGuard<'_> {
    fn drop(&mut self) {
        let _ = cleanup_socket(self.0);
    }
}

/// Shared daemon state served over the `elysian-dm` Unix IPC socket.
pub struct DmState {
    /// Authentication protocol and rate-limiting state.
    pub auth: AuthProtocolState,
    /// VT and seat session manager.
    pub seats: SeatManager,
    /// Discovered desktop sessions.
    pub sessions: Vec<SessionEntry>,
    /// Candidate system users before filtering.
    pub users: Vec<UserEntry>,
    /// `[Users]` visibility policy.
    pub users_cfg: UsersConfig,
    /// Default greeter VT.
    pub default_vt: u32,
    /// Active theme name.
    pub theme: String,
    /// Optional last validated power action (`poweroff`/`reboot`/`suspend`/`hibernate`).
    pub last_power_action: Option<String>,
    /// Optional domain-separated digest authorizing privileged `power-action` calls (`M65-2`).
    power_token_digest: Option<[u8; TOKEN_DIGEST_BYTES]>,
    /// Monotonic daemon start instant used for rate-limit lockout ticks.
    started_at: Instant,
}

impl Drop for DmState {
    fn drop(&mut self) {
        if let Some(digest) = &mut self.power_token_digest {
            zeroize_bytes(digest);
        }
    }
}

impl Default for DmState {
    fn default() -> Self {
        Self::new(DEFAULT_VT, "elysian-realm".to_owned())
    }
}

impl DmState {
    /// Creates a new empty daemon state.
    #[must_use]
    pub fn new(default_vt: u32, theme: String) -> Self {
        Self {
            auth: AuthProtocolState::new(),
            seats: SeatManager::new(),
            sessions: Vec::new(),
            users: Vec::new(),
            users_cfg: UsersConfig::default(),
            default_vt,
            theme,
            last_power_action: None,
            power_token_digest: None,
            started_at: Instant::now(),
        }
    }

    /// Configures the privileged authorization token digest required for `power-action` (`M65-2`).
    pub fn set_power_token(&mut self, token: &[u8]) {
        if let Some(existing) = &mut self.power_token_digest {
            zeroize_bytes(existing);
        }
        if token.is_empty() {
            self.power_token_digest = None;
        } else {
            self.power_token_digest = Some(keyed_token_digest(b"power-action", token));
        }
    }

    /// Verifies a `power-action` authorization token in constant time (`M65-2`).
    #[must_use]
    pub fn verify_power_token(&self, token: &[u8]) -> bool {
        let mut candidate = keyed_token_digest(b"power-action", token);
        let dummy = [0u8; TOKEN_DIGEST_BYTES];
        let (configured, expected) = match &self.power_token_digest {
            Some(digest) => (true, digest),
            None => (false, &dummy),
        };
        let ok = constant_time_eq_fixed(expected, &candidate) && configured;
        zeroize_bytes(&mut candidate);
        ok
    }

    fn now_tick(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
}

/// Thread-safe shared IPC server handle with bounded concurrent clients.
pub struct SharedDmServer {
    /// Protected daemon state.
    pub state: Mutex<DmState>,
    active_clients: AtomicUsize,
    max_clients: usize,
}

impl SharedDmServer {
    /// Wraps `state` with a hard concurrent client limit.
    #[must_use]
    pub fn new(state: DmState, max_clients: usize) -> Self {
        let cap = max_clients.clamp(1, MAX_CONCURRENT_CLIENTS);
        Self {
            state: Mutex::new(state),
            active_clients: AtomicUsize::new(0),
            max_clients: cap,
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

    /// Returns the number of currently active IPC client workers.
    #[must_use]
    pub fn active_clients(&self) -> usize {
        self.active_clients.load(Ordering::Acquire)
    }
}

struct ClientSlotGuard {
    server: Arc<SharedDmServer>,
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.server.active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Escapes a string for safe inclusion inside a JSON string literal.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Dispatches one bounded command line against `state` and returns a single-line JSON reply.
pub fn dispatch_ipc_line(state: &mut DmState, line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return r#"{"ok":false,"error":"empty_command"}"#.to_owned();
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return r#"{"ok":false,"error":"control_character"}"#.to_owned();
    }

    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    match cmd {
        "status" => {
            if parts.next().is_some() {
                return r#"{"ok":false,"error":"unexpected_argument"}"#.to_owned();
            }
            let visible_users = filter_users(&state.users, &state.users_cfg).len();
            format!(
                r#"{{"ok":true,"status":"running","theme":"{}","vt":{},"sessions":{},"active_sessions":{},"users":{},"max_sessions":{MAX_SESSIONS},"max_auth_attempts":{MAX_AUTH_ATTEMPTS}}}"#,
                json_escape(&state.theme),
                state.default_vt,
                state.sessions.len(),
                state.seats.sessions().len(),
                visible_users,
            )
        }
        "list-users" => {
            if parts.next().is_some() {
                return r#"{"ok":false,"error":"unexpected_argument"}"#.to_owned();
            }
            let users = filter_users(&state.users, &state.users_cfg);
            let mut body = String::from(r#"{"ok":true,"users":["#);
            for (idx, u) in users.iter().enumerate() {
                if idx > 0 {
                    body.push(',');
                }
                body.push_str(&format!(
                    r#"{{"name":"{}","uid":{},"gid":{},"home":"{}","shell":"{}"}}"#,
                    json_escape(&u.name),
                    u.uid,
                    u.gid,
                    json_escape(&u.home),
                    json_escape(&u.shell),
                ));
            }
            body.push_str("]}");
            body
        }
        "list-sessions" => {
            if parts.next().is_some() {
                return r#"{"ok":false,"error":"unexpected_argument"}"#.to_owned();
            }
            let mut body = String::from(r#"{"ok":true,"sessions":["#);
            for (idx, s) in state.sessions.iter().enumerate() {
                if idx > 0 {
                    body.push(',');
                }
                body.push_str(&format!(
                    r#"{{"id":"{}","name":"{}","kind":"{}","exec":"{}"}}"#,
                    json_escape(&s.id),
                    json_escape(&s.name),
                    s.kind.as_str(),
                    json_escape(&s.exec),
                ));
            }
            body.push_str(r#"],"active":["#);
            for (idx, m) in state.seats.sessions().iter().enumerate() {
                if idx > 0 {
                    body.push(',');
                }
                body.push_str(&format!(
                    r#"{{"id":{},"user":"{}","seat":"{}","vt":{},"session":"{}","kind":"{}"}}"#,
                    m.id,
                    json_escape(&m.user),
                    json_escape(&m.seat),
                    m.vt,
                    json_escape(&m.session_id),
                    m.kind.as_str(),
                ));
            }
            body.push_str("]}");
            body
        }
        "authenticate" => {
            let (Some(user), Some(token), None) = (parts.next(), parts.next(), parts.next()) else {
                return r#"{"ok":false,"error":"invalid_arguments"}"#.to_owned();
            };
            let now = state.now_tick();
            match state.auth.authenticate(user, token.as_bytes(), now) {
                AuthOutcome::Accepted { user } => {
                    format!(r#"{{"ok":true,"user":"{}"}}"#, json_escape(&user))
                }
                AuthOutcome::Rejected { remaining_attempts } => format!(
                    r#"{{"ok":false,"error":"auth_rejected","remaining_attempts":{remaining_attempts}}}"#
                ),
                AuthOutcome::LockedOut { retry_after_ticks } => format!(
                    r#"{{"ok":false,"error":"rate_limited","retry_after":{retry_after_ticks}}}"#
                ),
                AuthOutcome::InvalidInput => r#"{"ok":false,"error":"invalid_input"}"#.to_owned(),
            }
        }
        "launch-session" => {
            let Some(user) = parts.next() else {
                return r#"{"ok":false,"error":"invalid_arguments"}"#.to_owned();
            };
            let Some(session_id) = parts.next() else {
                return r#"{"ok":false,"error":"invalid_arguments"}"#.to_owned();
            };
            let seat = parts.next().unwrap_or("seat0");
            let preferred_vt = match parts.next() {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(v) => Some(v),
                    Err(_) => return r#"{"ok":false,"error":"invalid_vt"}"#.to_owned(),
                },
                None => None,
            };
            if parts.next().is_some() {
                return r#"{"ok":false,"error":"unexpected_argument"}"#.to_owned();
            }
            let Some(kind) = state
                .sessions
                .iter()
                .find(|s| s.id == session_id)
                .map(|s| s.kind)
            else {
                return r#"{"ok":false,"error":"unknown_session"}"#.to_owned();
            };
            if !state.auth.consume_launch_grant(user) {
                return r#"{"ok":false,"error":"unauthenticated"}"#.to_owned();
            }
            let vt = match state.seats.allocate_vt(preferred_vt) {
                Ok(v) => v,
                Err(err) => {
                    return format!(
                        r#"{{"ok":false,"error":"{}"}}"#,
                        json_escape(&err.to_string())
                    );
                }
            };
            match state
                .seats
                .register_session(user, seat, vt, session_id, kind, None)
            {
                Ok(managed_id) => {
                    let _ = state.seats.activate_session(managed_id);
                    format!(
                        r#"{{"ok":true,"managed_id":{managed_id},"user":"{}","seat":"{}","vt":{vt},"session":"{}","kind":"{}"}}"#,
                        json_escape(user),
                        json_escape(seat),
                        json_escape(session_id),
                        kind_str(kind),
                    )
                }
                Err(err) => format!(
                    r#"{{"ok":false,"error":"{}"}}"#,
                    json_escape(&err.to_string())
                ),
            }
        }
        "power-action" => {
            let action = match parts.next() {
                Some(a) => a,
                None => return r#"{"ok":false,"error":"invalid_arguments"}"#.to_owned(),
            };
            let Some(token) = parts.next() else {
                return r#"{"ok":false,"error":"unauthorized_power_action"}"#.to_owned();
            };
            if parts.next().is_some() {
                return r#"{"ok":false,"error":"invalid_arguments"}"#.to_owned();
            }
            if !matches!(action, "poweroff" | "reboot" | "suspend" | "hibernate") {
                return r#"{"ok":false,"error":"unsupported_power_action"}"#.to_owned();
            }
            if !state.verify_power_token(token.as_bytes()) {
                return r#"{"ok":false,"error":"unauthorized_power_action"}"#.to_owned();
            }
            state.last_power_action = Some(action.to_owned());
            format!(r#"{{"ok":true,"action":"{action}","accepted":true}}"#)
        }
        _ => r#"{"ok":false,"error":"unknown_command"}"#.to_owned(),
    }
}

const fn kind_str(kind: SessionKind) -> &'static str {
    kind.as_str()
}

fn read_bounded_line(
    reader: &mut BufReader<UnixStream>,
    line_buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<Option<usize>, String> {
    line_buf.clear();
    let limit = (max_bytes as u64).saturating_add(1);
    match reader.by_ref().take(limit).read_until(b'\n', line_buf) {
        Ok(0) => Ok(None),
        Ok(_) => {
            if line_buf.len() > max_bytes {
                return Err("request line exceeds limit".to_owned());
            }
            if line_buf.last() == Some(&b'\n') {
                line_buf.pop();
            }
            Ok(Some(line_buf.len()))
        }
        Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
            Err("client read timed out".to_owned())
        }
        Err(e) => Err(format!("client read failed: {e}")),
    }
}

/// Handles one connected IPC client stream with bounded timeouts and line size.
pub fn handle_client_stream(
    stream: &mut UnixStream,
    shared: &SharedDmServer,
    io_timeout: Duration,
) -> Result<u64, String> {
    stream
        .set_read_timeout(Some(io_timeout))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(io_timeout))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let read_stream = stream
        .try_clone()
        .map_err(|e| format!("failed to clone stream for reader: {e}"))?;
    let mut reader = BufReader::new(read_stream);
    let mut line_buf = Vec::with_capacity(MAX_IPC_LINE_BYTES.min(256));
    let mut handled = 0u64;

    loop {
        let Some(len) = read_bounded_line(&mut reader, &mut line_buf, MAX_IPC_LINE_BYTES)? else {
            break;
        };
        let reply = match std::str::from_utf8(&line_buf[..len]) {
            Ok(text) => {
                let mut state = lock_unpoisoned(&shared.state);
                dispatch_ipc_line(&mut state, text)
            }
            Err(_) => r#"{"ok":false,"error":"invalid_utf8"}"#.to_owned(),
        };
        zeroize_bytes(&mut line_buf);
        stream
            .write_all(reply.as_bytes())
            .map_err(|e| format!("reply write failed: {e}"))?;
        stream
            .write_all(b"\n")
            .map_err(|e| format!("reply newline write failed: {e}"))?;
        handled = handled.saturating_add(1);
    }

    Ok(handled)
}

/// Runs the bounded accept loop on `listener`, optionally stopping after `max_accepts`.
pub fn serve_listener(
    listener: UnixListener,
    io_timeout: Duration,
    shared: Arc<SharedDmServer>,
    max_accepts: Option<u64>,
) -> Result<(), String> {
    let mut accepted = 0u64;
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    let mut accept_err = None;

    for incoming in listener.incoming() {
        workers.retain(|h| !h.is_finished());
        match incoming {
            Ok(mut stream) => {
                let Some(slot) = shared.try_acquire_slot() else {
                    eprintln!("elysian-dm: client limit reached, dropping connection");
                    drop(stream);
                    accepted = accepted.saturating_add(1);
                    if max_accepts.is_some_and(|limit| accepted >= limit) {
                        break;
                    }
                    continue;
                };
                let srv = Arc::clone(&shared);
                match thread::Builder::new()
                    .name("elysian-dm-ipc".to_owned())
                    .spawn(move || {
                        let _slot = slot;
                        if let Err(err) = handle_client_stream(&mut stream, &srv, io_timeout) {
                            eprintln!("elysian-dm: client error: {err}");
                        }
                    }) {
                    Ok(handle) => workers.push(handle),
                    Err(err) => eprintln!("elysian-dm: failed to spawn ipc worker: {err}"),
                }
            }
            Err(err) => {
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
