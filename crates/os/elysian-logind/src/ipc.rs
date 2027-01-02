//! Hardened Unix domain socket IPC server and symlink-safe per-user runtime
//! directory provisioning for `elysian-logind`.

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::{
    INHIBIT_ALL, INHIBIT_HANDLE_POWER_KEY, INHIBIT_IDLE, INHIBIT_SHUTDOWN, INHIBIT_SLEEP,
    InhibitorMode, LogindManager, SessionKind, SessionState,
};

/// Default Unix domain control socket path.
pub const DEFAULT_SOCKET_PATH: &str = "/run/elysian-systemd/logind.sock";
/// Default parent directory for per-user runtime directories (`/run/user/<uid>`).
pub const DEFAULT_RUNTIME_BASE: &str = "/run/user";
/// Default seat registered when no `--seat` flags are supplied.
pub const DEFAULT_SEAT: &str = "seat0";
/// Maximum accepted single-line IPC request size in bytes.
pub const MAX_REQUEST_BYTES: usize = 4096;
/// Maximum `sockaddr_un.sun_path` length on Linux (excluding trailing NUL).
pub const MAX_SUN_PATH_BYTES: usize = 107;
/// Per-connection read and write timeout to prevent stalled-client DoS.
pub const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum concurrent client handler threads served by [`serve_listener`].
pub const MAX_CONCURRENT_CLIENTS: usize = 32;

/// Daemon runtime configuration for `elysian-logind`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogindConfig {
    /// Hardened Unix domain control socket path.
    pub socket_path: PathBuf,
    /// Parent directory for per-user `0700` runtime directories.
    pub runtime_base: PathBuf,
    /// Initial seats registered before accepting connections.
    pub seats: Vec<String>,
    /// Optional cap on accepted connections (useful for tests/bounded runs).
    pub max_accepts: Option<usize>,
}

impl Default for LogindConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            runtime_base: PathBuf::from(DEFAULT_RUNTIME_BASE),
            seats: vec![DEFAULT_SEAT.to_string()],
            max_accepts: None,
        }
    }
}

/// Shared daemon state protected by a mutex for concurrent client handlers.
pub struct LogindService {
    manager: LogindManager,
    runtime_base: PathBuf,
}

impl LogindService {
    /// Create a service backed by `manager` and `runtime_base`.
    #[must_use]
    pub fn new(manager: LogindManager, runtime_base: PathBuf) -> Self {
        Self {
            manager,
            runtime_base,
        }
    }

    /// Borrow the underlying [`LogindManager`].
    #[must_use]
    pub fn manager(&self) -> &LogindManager {
        &self.manager
    }

    /// Process a single line-framed IPC command and return a single-line JSON reply.
    pub fn handle_command(&mut self, line: &str) -> String {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return err_json("empty command");
        }
        let mut parts = trimmed.split_whitespace();
        let Some(cmd) = parts.next() else {
            return err_json("empty command");
        };
        let kv = match parse_kv_args(parts) {
            Ok(v) => v,
            Err(msg) => return err_json(&msg),
        };
        match cmd {
            "create-session" => self.cmd_create_session(&kv),
            "activate-session" => self.cmd_activate_session(&kv),
            "deactivate-session" => self.cmd_deactivate_session(&kv),
            "terminate-session" => self.cmd_terminate_session(&kv),
            "list-sessions" => self.cmd_list_sessions(),
            "list-seats" => self.cmd_list_seats(),
            "list-users" => self.cmd_list_users(),
            "inhibit" => self.cmd_inhibit(&kv),
            "release-inhibit" => self.cmd_release_inhibit(&kv),
            "list-inhibitors" => self.cmd_list_inhibitors(),
            "power-action" => self.cmd_power_action(&kv),
            _ => err_json("unknown command"),
        }
    }

    fn cmd_create_session(&mut self, kv: &[(&str, &str)]) -> String {
        let uid = match parse_required_u32(kv, "uid") {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        let seat = find_arg(kv, "seat").unwrap_or(DEFAULT_SEAT);
        let kind = match find_arg(kv, "kind").unwrap_or("tty") {
            "tty" => SessionKind::Tty,
            "graphical" => SessionKind::Graphical,
            "user" => SessionKind::User,
            _ => return err_json("invalid session kind"),
        };
        let id = match self.manager.open_session(uid, seat, kind) {
            Ok(id) => id,
            Err(e) => return err_json(&e.to_string()),
        };
        let runtime_dir = match provision_user_runtime_dir(&self.runtime_base, uid) {
            Ok(dir) => dir,
            Err(e) => {
                let _ = self.manager.terminate_session(id, 0, true);
                return err_json(&format!("runtime dir provisioning failed: {e}"));
            }
        };
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"ok\":true,\"session_id\":{id},\"uid\":{uid},\"seat\":\"{}\",\"runtime_dir\":\"{}\"}}",
            json_escape(seat),
            json_escape(&runtime_dir.to_string_lossy()),
        );
        out
    }

    fn cmd_activate_session(&mut self, kv: &[(&str, &str)]) -> String {
        let id = match parse_required_u64(kv, "id") {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        match self.manager.activate_session(id) {
            Ok(()) => format!("{{\"ok\":true,\"session_id\":{id},\"state\":\"active\"}}"),
            Err(e) => err_json(&e.to_string()),
        }
    }

    fn cmd_deactivate_session(&mut self, kv: &[(&str, &str)]) -> String {
        let id = match parse_required_u64(kv, "id") {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        match self.manager.deactivate_session(id) {
            Ok(()) => format!("{{\"ok\":true,\"session_id\":{id},\"state\":\"online\"}}"),
            Err(e) => err_json(&e.to_string()),
        }
    }

    fn cmd_terminate_session(&mut self, kv: &[(&str, &str)]) -> String {
        let id = match parse_required_u64(kv, "id") {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        let (caller_uid, privileged) = match parse_caller(kv) {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        let uid = match self.manager.session(id) {
            Some(s) => s.uid,
            None => return err_json("unknown session"),
        };
        if let Err(e) = self.manager.terminate_session(id, caller_uid, privileged) {
            return err_json(&e.to_string());
        }
        let runtime_cleaned = if !self.manager.has_live_session_for_uid(uid) {
            match cleanup_user_runtime_dir(&self.runtime_base, uid) {
                Ok(removed) => removed,
                Err(e) => return err_json(&format!("runtime dir cleanup failed: {e}")),
            }
        } else {
            false
        };
        format!(
            "{{\"ok\":true,\"session_id\":{id},\"state\":\"closing\",\"runtime_cleaned\":{runtime_cleaned}}}"
        )
    }

    fn cmd_list_sessions(&self) -> String {
        let mut out = String::from("{\"ok\":true,\"sessions\":[");
        for (idx, s) in self.manager.sessions().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"id\":{},\"uid\":{},\"seat\":\"{}\",\"kind\":\"{}\",\"state\":\"{}\",\"locked\":{}}}",
                s.id,
                s.uid,
                json_escape(&s.seat),
                kind_str(s.kind),
                state_str(s.state),
                s.locked,
            );
        }
        out.push_str("]}");
        out
    }

    fn cmd_list_seats(&self) -> String {
        let mut out = String::from("{\"ok\":true,\"seats\":[");
        for (idx, seat) in self.manager.seats().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\"", json_escape(seat));
        }
        out.push_str("]}");
        out
    }

    fn cmd_list_users(&self) -> String {
        let mut out = String::from("{\"ok\":true,\"users\":[");
        for (idx, uid) in self.manager.active_users().into_iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "{uid}");
        }
        out.push_str("]}");
        out
    }

    fn cmd_inhibit(&mut self, kv: &[(&str, &str)]) -> String {
        let uid = match parse_required_u32(kv, "uid") {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        let what_raw = match find_arg(kv, "what") {
            Some(v) => v,
            None => return err_json("missing what"),
        };
        let what = match parse_inhibit_mask(what_raw) {
            Ok(m) => m,
            Err(e) => return err_json(&e),
        };
        let mode = match find_arg(kv, "mode").unwrap_or("block") {
            "block" => InhibitorMode::Block,
            "delay" => InhibitorMode::Delay,
            _ => return err_json("invalid inhibitor mode"),
        };
        match self.manager.acquire_inhibitor(uid, what, mode) {
            Ok(id) => format!(
                "{{\"ok\":true,\"inhibitor_id\":{id},\"what\":{what},\"mode\":\"{}\"}}",
                mode_str(mode)
            ),
            Err(e) => err_json(&e.to_string()),
        }
    }

    fn cmd_release_inhibit(&mut self, kv: &[(&str, &str)]) -> String {
        let id = match parse_required_u64(kv, "id") {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        let (caller_uid, privileged) = match parse_caller(kv) {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        match self.manager.release_inhibitor(id, caller_uid, privileged) {
            Ok(()) => format!("{{\"ok\":true,\"inhibitor_id\":{id}}}"),
            Err(e) => err_json(&e.to_string()),
        }
    }

    fn cmd_list_inhibitors(&self) -> String {
        let mut out = String::from("{\"ok\":true,\"inhibitors\":[");
        for (idx, inh) in self.manager.inhibitors().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"id\":{},\"uid\":{},\"what\":{},\"mode\":\"{}\"}}",
                inh.id,
                inh.uid,
                inh.what,
                mode_str(inh.mode),
            );
        }
        out.push_str("]}");
        out
    }

    fn cmd_power_action(&self, kv: &[(&str, &str)]) -> String {
        let action = match find_arg(kv, "action") {
            Some(v) => v,
            None => return err_json("missing action"),
        };
        let mask = match action {
            "poweroff" | "reboot" => INHIBIT_SHUTDOWN,
            "suspend" | "hibernate" => INHIBIT_SLEEP,
            _ => return err_json("unknown power action"),
        };
        if self.manager.is_blocked(mask) {
            let mut out = String::new();
            let _ = write!(
                out,
                "{{\"ok\":false,\"error\":\"blocked by active inhibitor\",\"blocked\":true,\"action\":\"{}\"}}",
                json_escape(action),
            );
            return out;
        }
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"ok\":true,\"action\":\"{}\",\"allowed\":true}}",
            json_escape(action),
        );
        out
    }
}

/// Validate a Unix domain socket path for length, traversal, NUL, and `/nix/store`.
pub fn validate_socket_path(path: &Path) -> Result<(), String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "socket path must be valid UTF-8".to_string())?;
    if raw.is_empty() || raw.contains('\0') {
        return Err("socket path must be non-empty without NUL bytes".to_string());
    }
    if raw.len() > MAX_SUN_PATH_BYTES {
        return Err(format!(
            "socket path exceeds sun_path limit ({} > {MAX_SUN_PATH_BYTES})",
            raw.len()
        ));
    }
    if !path.is_absolute() {
        return Err("socket path must be absolute".to_string());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("socket path must not contain '..'".to_string());
    }
    if has_path_prefix_ci(raw, "/nix/store") {
        return Err("socket path must not reside under /nix/store".to_string());
    }
    if path.file_name().is_none() || path.parent().is_none() {
        return Err("socket path must name a file inside a directory".to_string());
    }
    Ok(())
}

/// Validate a runtime base path (e.g. `/run/user`) for absolute form and safety.
pub fn validate_runtime_base(path: &Path) -> Result<(), String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "runtime base must be valid UTF-8".to_string())?;
    if raw.is_empty() || raw.contains('\0') {
        return Err("runtime base must be non-empty without NUL bytes".to_string());
    }
    if !path.is_absolute() {
        return Err("runtime base must be absolute".to_string());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("runtime base must not contain '..'".to_string());
    }
    if has_path_prefix_ci(raw, "/nix/store") {
        return Err("runtime base must not reside under /nix/store".to_string());
    }
    Ok(())
}

/// Bind a hardened Unix domain stream socket after validating parent directory
/// permissions (`mode & 0o007 == 0`) and rejecting symlinks or non-sockets.
pub fn bind_hardened_socket(socket_path: &Path) -> Result<UnixListener, String> {
    validate_socket_path(socket_path)?;
    let parent = socket_path
        .parent()
        .ok_or_else(|| "socket path missing parent directory".to_string())?;
    ensure_socket_parent_dir(parent)?;

    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err("refusing to bind over symlink at socket path".to_string());
            }
            if !ft.is_socket() {
                return Err("refusing to replace non-socket at socket path".to_string());
            }
            fs::remove_file(socket_path)
                .map_err(|e| format!("failed to remove stale socket: {e}"))?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to inspect socket path: {e}")),
    }

    let listener =
        UnixListener::bind(socket_path).map_err(|e| format!("failed to bind socket: {e}"))?;
    fs::set_permissions(socket_path, Permissions::from_mode(0o660))
        .map_err(|e| format!("failed to set socket mode 0660: {e}"))?;
    let bound_meta = fs::symlink_metadata(socket_path)
        .map_err(|e| format!("failed to verify bound socket: {e}"))?;
    if bound_meta.file_type().is_symlink() || !bound_meta.file_type().is_socket() {
        return Err("bound path is not a regular Unix socket".to_string());
    }
    Ok(listener)
}

/// Ensure the runtime base directory exists and is a non-symlink directory.
pub fn ensure_runtime_base(runtime_base: &Path) -> Result<(), String> {
    validate_runtime_base(runtime_base)?;
    match fs::symlink_metadata(runtime_base) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("runtime base exists and is not a real directory".to_string());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(runtime_base)
                .map_err(|err| format!("failed to create runtime base: {err}"))?;
            let meta = fs::symlink_metadata(runtime_base)
                .map_err(|err| format!("failed to stat runtime base: {err}"))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("created runtime base is not a real directory".to_string());
            }
        }
        Err(e) => return Err(format!("failed to inspect runtime base: {e}")),
    }
    Ok(())
}

/// Symlink-safely create or verify `<runtime_base>/<uid>` with mode `0700`.
pub fn provision_user_runtime_dir(runtime_base: &Path, uid: u32) -> Result<PathBuf, String> {
    ensure_runtime_base(runtime_base)?;
    let dir = runtime_base.join(uid.to_string());
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("user runtime path exists and is not a real directory".to_string());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|err| format!("failed to create user runtime dir: {err}"))?;
        }
        Err(e) => return Err(format!("failed to inspect user runtime dir: {e}")),
    }
    fs::set_permissions(&dir, Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to set runtime dir mode 0700: {e}"))?;
    let meta =
        fs::symlink_metadata(&dir).map_err(|e| format!("failed to verify runtime dir: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() || (meta.mode() & 0o077) != 0 {
        return Err("user runtime dir failed post-create security verification".to_string());
    }
    Ok(dir)
}

/// Symlink-safely remove `<runtime_base>/<uid>` when the user's last session closes.
pub fn cleanup_user_runtime_dir(runtime_base: &Path, uid: u32) -> Result<bool, String> {
    validate_runtime_base(runtime_base)?;
    let base_meta = match fs::symlink_metadata(runtime_base) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed to inspect runtime base: {e}")),
    };
    if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
        return Err("runtime base is not a real directory".to_string());
    }
    let dir = runtime_base.join(uid.to_string());
    let meta = match fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed to inspect user runtime dir: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("refusing to remove non-directory or symlink at user runtime path".to_string());
    }
    fs::remove_dir_all(&dir).map_err(|e| format!("failed to remove user runtime dir: {e}"))?;
    Ok(true)
}

/// Serve incoming IPC connections on `listener` using bounded concurrent worker
/// threads and per-connection read/write timeouts.
pub fn serve_listener(
    listener: UnixListener,
    service: Arc<Mutex<LogindService>>,
    max_accepts: Option<usize>,
) -> Result<(), String> {
    let active_clients = Arc::new(Mutex::new(0usize));
    let mut accepted = 0usize;
    loop {
        if let Some(limit) = max_accepts
            && accepted >= limit
        {
            break;
        }
        let (stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("accept failed: {e}")),
        };
        accepted += 1;

        let admitted = {
            let mut active = active_clients
                .lock()
                .map_err(|_| "client counter lock poisoned".to_string())?;
            if *active >= MAX_CONCURRENT_CLIENTS {
                false
            } else {
                *active += 1;
                true
            }
        };
        if !admitted {
            let mut writer = stream;
            let _ = writer.set_write_timeout(Some(IO_TIMEOUT));
            let _ = writer.write_all(b"{\"ok\":false,\"error\":\"too many clients\"}\n");
            continue;
        }

        let svc = Arc::clone(&service);
        let counter = Arc::clone(&active_clients);
        if thread::Builder::new()
            .name("elysian-logind-client".to_string())
            .spawn(move || {
                let _ = handle_client(stream, &svc);
                if let Ok(mut active) = counter.lock() {
                    *active = active.saturating_sub(1);
                }
            })
            .is_err()
            && let Ok(mut active) = active_clients.lock()
        {
            *active = active.saturating_sub(1);
        }
    }
    Ok(())
}

fn handle_client(mut stream: UnixStream, service: &Arc<Mutex<LogindService>>) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let line = match read_bounded_line(&stream, MAX_REQUEST_BYTES) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(()),
        Err(e) => {
            let reply = format!("{}\n", err_json(&e));
            return stream.write_all(reply.as_bytes());
        }
    };
    let reply = {
        let mut guard = service
            .lock()
            .map_err(|_| io::Error::other("service lock poisoned"))?;
        guard.handle_command(&line)
    };
    stream.write_all(reply.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()
}

fn read_bounded_line(stream: &UnixStream, max_bytes: usize) -> Result<Option<String>, String> {
    let reader = BufReader::new(stream);
    let mut buf = Vec::with_capacity(256.min(max_bytes));
    let read = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if read == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err("request exceeds maximum size".to_string());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "request must be valid UTF-8".to_string())
}

fn ensure_socket_parent_dir(parent: &Path) -> Result<(), String> {
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("socket parent exists and is not a real directory".to_string());
            }
            if (meta.mode() & 0o007) != 0 {
                return Err("socket parent directory must not be world-accessible".to_string());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(parent)
                .map_err(|err| format!("failed to create socket parent dir: {err}"))?;
            fs::set_permissions(parent, Permissions::from_mode(0o750))
                .map_err(|err| format!("failed to set socket parent mode 0750: {err}"))?;
            let meta = fs::symlink_metadata(parent)
                .map_err(|err| format!("failed to verify socket parent dir: {err}"))?;
            if meta.file_type().is_symlink()
                || !meta.file_type().is_dir()
                || (meta.mode() & 0o007) != 0
            {
                return Err("socket parent directory failed security verification".to_string());
            }
        }
        Err(e) => return Err(format!("failed to inspect socket parent dir: {e}")),
    }
    Ok(())
}

fn has_path_prefix_ci(path: &str, prefix: &str) -> bool {
    if path.len() < prefix.len() {
        return false;
    }
    let Some(head) = path.get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == b'/'
}

fn parse_kv_args<'a>(
    parts: impl Iterator<Item = &'a str>,
) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut out = Vec::new();
    for tok in parts {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(format!("expected key=value argument, got '{tok}'"));
        };
        if k.is_empty() || v.is_empty() {
            return Err("empty key or value in argument".to_string());
        }
        out.push((k, v));
    }
    Ok(out)
}

fn find_arg<'a>(kv: &'a [(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    kv.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

fn parse_required_u32(kv: &[(&str, &str)], key: &str) -> Result<u32, String> {
    let raw = find_arg(kv, key).ok_or_else(|| format!("missing {key}"))?;
    raw.parse::<u32>()
        .map_err(|_| format!("invalid integer for {key}"))
}

fn parse_required_u64(kv: &[(&str, &str)], key: &str) -> Result<u64, String> {
    let raw = find_arg(kv, key).ok_or_else(|| format!("missing {key}"))?;
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {key}"))
}

fn parse_caller(kv: &[(&str, &str)]) -> Result<(u32, bool), String> {
    let privileged = match find_arg(kv, "privileged") {
        Some("true") => true,
        Some("false") | None => false,
        Some(_) => return Err("invalid privileged flag".to_string()),
    };
    let caller_uid = match find_arg(kv, "caller_uid") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| "invalid caller_uid".to_string())?,
        None if privileged => 0,
        None => return Err("missing caller_uid (or privileged=true)".to_string()),
    };
    Ok((caller_uid, privileged))
}

fn parse_inhibit_mask(raw: &str) -> Result<u8, String> {
    if let Ok(num) = raw.parse::<u8>() {
        if num == 0 || (num & !INHIBIT_ALL) != 0 {
            return Err("invalid inhibit mask".to_string());
        }
        return Ok(num);
    }
    let mut mask = 0u8;
    for part in raw.split(',') {
        match part {
            "shutdown" => mask |= INHIBIT_SHUTDOWN,
            "sleep" => mask |= INHIBIT_SLEEP,
            "idle" => mask |= INHIBIT_IDLE,
            "power-key" => mask |= INHIBIT_HANDLE_POWER_KEY,
            "all" => mask |= INHIBIT_ALL,
            _ => return Err("unknown inhibit target".to_string()),
        }
    }
    if mask == 0 {
        return Err("empty inhibit target".to_string());
    }
    Ok(mask)
}

fn state_str(state: SessionState) -> &'static str {
    match state {
        SessionState::Opening => "opening",
        SessionState::Active => "active",
        SessionState::Online => "online",
        SessionState::Closing => "closing",
    }
}

fn kind_str(kind: SessionKind) -> &'static str {
    match kind {
        SessionKind::Tty => "tty",
        SessionKind::Graphical => "graphical",
        SessionKind::User => "user",
    }
}

fn mode_str(mode: InhibitorMode) -> &'static str {
    match mode {
        InhibitorMode::Block => "block",
        InhibitorMode::Delay => "delay",
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn err_json(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(msg))
}
