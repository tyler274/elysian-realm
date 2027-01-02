//! Hardened Unix domain socket control IPC protocol, server helpers, and client.

use std::path::{Path, PathBuf};

use crate::KwinError;
use crate::geometry::QuickTileZone;
use crate::rules::{load_rules_file, load_rules_file_confined};
use crate::workspace::{DesktopId, WindowId, Workspace};

/// Maximum Unix `sun_path` byte length (excluding trailing NUL).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
/// Maximum accepted single-line IPC command size in bytes.
pub const MAX_IPC_LINE_BYTES: usize = 4_096;
/// Maximum accepted IPC reply payload size in bytes.
pub const MAX_IPC_REPLY_BYTES: usize = 65_536;

/// Parsed control command accepted by `elysian-kwin` over its control socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlCommand {
    /// Lists managed windows in deterministic ID order.
    ListWindows,
    /// Focuses and raises `window_id`.
    Focus(WindowId),
    /// Applies a Quick Tile zone to `window_id`.
    Tile(WindowId, QuickTileZone),
    /// Switches to virtual desktop `desktop_id`.
    SwitchDesktop(DesktopId),
    /// Reloads declarative window rules from an optional path (or configured path).
    ReloadRules(Option<PathBuf>),
    /// Returns compositor workspace and frame statistics.
    Stats,
    /// Returns direct-scanout eligibility status.
    DirectScanoutStatus,
    /// Requests graceful compositor shutdown.
    Quit,
    /// Liveness check returning `OK PONG`.
    Ping,
}

impl ControlCommand {
    /// Parses a single text control line into a typed [`ControlCommand`].
    pub fn parse_line(line: &str) -> Result<Self, KwinError> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(KwinError::InvalidCommand("empty control command"));
        }
        if trimmed.len() > MAX_IPC_LINE_BYTES {
            return Err(KwinError::LimitExceeded("control command too long"));
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(KwinError::InvalidCommand(
                "control command contains control byte",
            ));
        }
        let mut parts = trimmed.split_whitespace();
        let verb = parts
            .next()
            .ok_or(KwinError::InvalidCommand("missing command verb"))?;
        match verb {
            "list-windows" => ensure_no_extra(&mut parts).map(|()| Self::ListWindows),
            "focus" => {
                let id = parse_u64_arg(parts.next(), "missing window id")?;
                ensure_no_extra(&mut parts)?;
                Ok(Self::Focus(WindowId(id)))
            }
            "tile" => {
                let id = parse_u64_arg(parts.next(), "missing window id")?;
                let zone_raw = parts
                    .next()
                    .ok_or(KwinError::InvalidCommand("missing quick-tile zone"))?;
                ensure_no_extra(&mut parts)?;
                Ok(Self::Tile(WindowId(id), QuickTileZone::parse(zone_raw)?))
            }
            "switch-desktop" => {
                let id = parse_u32_arg(parts.next(), "missing desktop id")?;
                ensure_no_extra(&mut parts)?;
                Ok(Self::SwitchDesktop(DesktopId(id)))
            }
            "reload-rules" => {
                let path = parts.next().map(PathBuf::from);
                ensure_no_extra(&mut parts)?;
                Ok(Self::ReloadRules(path))
            }
            "stats" => ensure_no_extra(&mut parts).map(|()| Self::Stats),
            "direct-scanout-status" => {
                ensure_no_extra(&mut parts).map(|()| Self::DirectScanoutStatus)
            }
            "quit" => ensure_no_extra(&mut parts).map(|()| Self::Quit),
            "ping" | "PING" => ensure_no_extra(&mut parts).map(|()| Self::Ping),
            _ => Err(KwinError::InvalidCommand("unknown control command")),
        }
    }

    /// Formats the command back into its canonical wire line (without trailing newline).
    pub fn to_wire_line(&self) -> String {
        match self {
            Self::ListWindows => "list-windows".to_string(),
            Self::Focus(id) => format!("focus {}", id.0),
            Self::Tile(id, zone) => format!("tile {} {}", id.0, zone.as_str()),
            Self::SwitchDesktop(id) => format!("switch-desktop {}", id.0),
            Self::ReloadRules(Some(path)) => format!("reload-rules {}", path.display()),
            Self::ReloadRules(None) => "reload-rules".to_string(),
            Self::Stats => "stats".to_string(),
            Self::DirectScanoutStatus => "direct-scanout-status".to_string(),
            Self::Quit => "quit".to_string(),
            Self::Ping => "ping".to_string(),
        }
    }
}

fn ensure_no_extra<'a>(parts: &mut impl Iterator<Item = &'a str>) -> Result<(), KwinError> {
    if parts.next().is_some() {
        return Err(KwinError::InvalidCommand("unexpected trailing argument"));
    }
    Ok(())
}

fn parse_u64_arg(raw: Option<&str>, missing: &'static str) -> Result<u64, KwinError> {
    let text = raw.ok_or(KwinError::InvalidCommand(missing))?;
    text.parse::<u64>()
        .map_err(|_| KwinError::InvalidCommand("invalid integer window id"))
}

fn parse_u32_arg(raw: Option<&str>, missing: &'static str) -> Result<u32, KwinError> {
    let text = raw.ok_or(KwinError::InvalidCommand(missing))?;
    text.parse::<u32>()
        .map_err(|_| KwinError::InvalidCommand("invalid integer desktop id"))
}

/// Validates a Unix domain socket path for `sun_path` length, absolute form,
/// and absence of traversal, control, or backslash bytes.
pub fn validate_socket_path(path: &Path) -> Result<(), KwinError> {
    let raw = path
        .to_str()
        .ok_or(KwinError::InvalidPath("socket path must be valid UTF-8"))?;
    if raw.is_empty() || raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(KwinError::InvalidPath("socket path exceeds sun_path limit"));
    }
    if !raw.starts_with('/') || raw.ends_with('/') {
        return Err(KwinError::InvalidPath(
            "socket path must be absolute without trailing '/'",
        ));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(KwinError::InvalidPath(
            "socket path contains forbidden byte",
        ));
    }
    for seg in raw[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(KwinError::InvalidPath(
                "socket path contains traversal segment",
            ));
        }
    }
    Ok(())
}

/// Executes a [`ControlCommand`] against `workspace` with `rules_dir = None`
/// (rejecting any `ReloadRules(Some(_))` path override).
pub fn execute_command(
    workspace: &mut Workspace,
    cmd: ControlCommand,
    default_rules_path: Option<&Path>,
    should_quit: &mut bool,
) -> String {
    execute_command_with_rules_dir(workspace, cmd, default_rules_path, None, should_quit)
}

/// Executes a [`ControlCommand`] against `workspace`, confining any
/// `ReloadRules(Some(path))` override strictly inside `rules_dir`.
///
/// When `rules_dir` is `None`, `ReloadRules(Some(_))` is rejected outright.
pub fn execute_command_with_rules_dir(
    workspace: &mut Workspace,
    cmd: ControlCommand,
    default_rules_path: Option<&Path>,
    rules_dir: Option<&Path>,
    should_quit: &mut bool,
) -> String {
    match cmd {
        ControlCommand::Ping => "OK PONG\n".to_string(),
        ControlCommand::Quit => {
            *should_quit = true;
            "OK QUITTING\n".to_string()
        }
        ControlCommand::ListWindows => {
            let mut entries = Vec::new();
            for win in workspace.all_windows() {
                let focused = workspace.focused() == Some(win.id);
                entries.push(format!(
                    "id={} app={} desktop={} layer={} geom={},{},{}x{} tile={} focused={}",
                    win.id.0,
                    escape_token(&win.app_id),
                    win.desktop.0,
                    win.layer.as_str(),
                    win.geometry.x,
                    win.geometry.y,
                    win.geometry.width,
                    win.geometry.height,
                    win.state.tile_zone.as_str(),
                    focused
                ));
            }
            format!(
                "OK WINDOWS count={} [{}]\n",
                entries.len(),
                entries.join("; ")
            )
        }
        ControlCommand::Focus(id) => match workspace.focus_window(id) {
            Ok(()) => format!("OK FOCUSED id={}\n", id.0),
            Err(err) => format!("ERR {err}\n"),
        },
        ControlCommand::Tile(id, zone) => match workspace.quick_tile(id, zone) {
            Ok(g) => format!(
                "OK TILED id={} zone={} geom={},{},{}x{}\n",
                id.0,
                zone.as_str(),
                g.x,
                g.y,
                g.width,
                g.height
            ),
            Err(err) => format!("ERR {err}\n"),
        },
        ControlCommand::SwitchDesktop(id) => match workspace.switch_desktop(id) {
            Ok(()) => format!("OK DESKTOP id={}\n", id.0),
            Err(err) => format!("ERR {err}\n"),
        },
        ControlCommand::ReloadRules(path_override) => {
            let rules = match path_override {
                Some(override_path) => {
                    let Some(dir) = rules_dir else {
                        return "ERR invalid path: rule override rejected without configured rules_dir\n"
                            .to_string();
                    };
                    match load_rules_file_confined(&override_path, dir) {
                        Ok(r) => r,
                        Err(err) => return format!("ERR {err}\n"),
                    }
                }
                None => {
                    let Some(path) = default_rules_path else {
                        return "ERR invalid config: no rules path configured\n".to_string();
                    };
                    match load_rules_file(path) {
                        Ok(r) => r,
                        Err(err) => return format!("ERR {err}\n"),
                    }
                }
            };
            let count = rules.len();
            match workspace.reload_rules(rules) {
                Ok(matched) => format!("OK RULES_RELOADED rules={count} matched={matched}\n"),
                Err(err) => format!("ERR {err}\n"),
            }
        }
        ControlCommand::Stats => {
            let st = workspace.stats();
            let focused = st
                .focused
                .map_or_else(|| "-".to_string(), |w| w.0.to_string());
            let scanout = st
                .direct_scanout_candidate
                .map_or_else(|| "-".to_string(), |w| w.0.to_string());
            format!(
                "OK STATS windows={} visible={} focused={focused} desktop={} activity={} rules={} effects={} frames={} scanout={scanout}\n",
                st.total_windows,
                st.visible_windows,
                st.active_desktop.0,
                st.active_activity.0,
                st.rule_count,
                st.active_effects,
                st.frames_rendered
            )
        }
        ControlCommand::DirectScanoutStatus => {
            let status = workspace.evaluate_direct_scanout();
            let candidate = status
                .candidate
                .map_or_else(|| "-".to_string(), |w| w.0.to_string());
            format!(
                "OK SCANOUT active={} candidate={candidate} reason={}\n",
                status.candidate.is_some(),
                status.reason
            )
        }
    }
}

fn escape_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

#[cfg(unix)]
mod unix_ipc {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::{
        MAX_IPC_LINE_BYTES, MAX_IPC_REPLY_BYTES, MAX_UNIX_SOCKET_PATH_BYTES, validate_socket_path,
    };
    use crate::KwinError;

    const IO_TIMEOUT: Duration = Duration::from_secs(2);
    static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

    /// Removes the bound Unix socket on drop only if the path is still a socket.
    pub struct SocketGuard(PathBuf);

    impl SocketGuard {
        /// Returns the guarded socket path.
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.0)
                && meta.file_type().is_socket()
            {
                let _ = fs::remove_file(&self.0);
            }
        }
    }

    fn ensure_ancestors_not_symlink(path: &Path) -> Result<(), KwinError> {
        let mut cur = PathBuf::new();
        for comp in path.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(KwinError::InvalidPath(
                            "socket ancestor must be a real directory",
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => return Err(KwinError::Io(err.to_string())),
            }
        }
        Ok(())
    }

    fn ensure_socket_parent_dir(parent: &Path) -> Result<(), KwinError> {
        ensure_ancestors_not_symlink(parent)?;
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(KwinError::InvalidPath(
                        "socket parent must be a real directory",
                    ));
                }
                let mode = meta.permissions().mode();
                if (mode & 0o007) != 0 {
                    return Err(KwinError::InvalidPath(
                        "socket parent directory must not be world-accessible",
                    ));
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(grandparent) = parent.parent()
                    && !grandparent.as_os_str().is_empty()
                    && fs::symlink_metadata(grandparent).is_err()
                {
                    ensure_socket_parent_dir(grandparent)?;
                }
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| KwinError::Io(e.to_string()))
            }
            Err(err) => Err(KwinError::Io(err.to_string())),
        }
    }

    /// Binds a hardened non-blocking Unix domain socket with `0600` permissions.
    ///
    /// Mandatory parent-directory invariant: the leaf parent must be a real,
    /// symlink-free directory with `(mode & 0o007) == 0` (typically `0700` owned
    /// by the compositor user, or a `1770` sticky shared directory containing a
    /// private `0700` subdirectory). To eliminate the bind-before-chmod race
    /// window without calling `unsafe` `umask`, the socket is bound inside a
    /// private `0700` staging directory, restricted to `0600`, and atomically
    /// renamed into place.
    pub fn bind_hardened_unix_socket(
        path: &Path,
    ) -> Result<(UnixListener, SocketGuard), KwinError> {
        validate_socket_path(path)?;
        let parent = path
            .parent()
            .ok_or(KwinError::InvalidPath("socket path missing parent"))?;
        ensure_socket_parent_dir(parent)?;

        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(KwinError::InvalidPath(
                    "refusing to replace symlink or non-socket at socket path",
                ));
            }
            fs::remove_file(path).map_err(|e| KwinError::Io(e.to_string()))?;
        }

        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = parent.join(format!(".k{}-{seq}", std::process::id() % 10_000));
        let stage_sock = stage_dir.join("s");
        let stage_len = stage_sock
            .to_str()
            .ok_or(KwinError::InvalidPath("staging socket path not UTF-8"))?
            .len();
        if stage_len > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(KwinError::InvalidPath(
                "staging socket path exceeds sun_path limit",
            ));
        }

        fs::DirBuilder::new()
            .mode(0o700)
            .create(&stage_dir)
            .map_err(|e| KwinError::Io(e.to_string()))?;

        let bind_res = (|| -> Result<UnixListener, KwinError> {
            let listener =
                UnixListener::bind(&stage_sock).map_err(|e| KwinError::Io(e.to_string()))?;
            fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))
                .map_err(|e| KwinError::Io(e.to_string()))?;
            if let Ok(meta) = fs::symlink_metadata(path)
                && (meta.file_type().is_symlink() || !meta.file_type().is_socket())
            {
                return Err(KwinError::InvalidPath(
                    "refusing to replace symlink or non-socket at socket path",
                ));
            }
            fs::rename(&stage_sock, path).map_err(|e| KwinError::Io(e.to_string()))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| KwinError::Io(e.to_string()))?;
            Ok(listener)
        })();

        let _ = fs::remove_file(&stage_sock);
        let _ = fs::remove_dir(&stage_dir);

        let listener = bind_res?;
        Ok((listener, SocketGuard(path.to_path_buf())))
    }

    /// Reads one bounded, control-byte-free line from a Unix stream.
    pub fn read_bounded_line(
        stream: &mut UnixStream,
        max_bytes: usize,
    ) -> Result<String, KwinError> {
        let mut line = String::new();
        let limit = (max_bytes as u64).saturating_add(1);
        let mut reader = BufReader::new(stream.by_ref().take(limit));
        let n = reader
            .read_line(&mut line)
            .map_err(|e| KwinError::Io(e.to_string()))?;
        if n == 0 {
            return Ok(String::new());
        }
        if line.len() > max_bytes {
            return Err(KwinError::LimitExceeded("IPC line exceeds maximum length"));
        }
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        if line.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(KwinError::InvalidCommand("IPC line contains control byte"));
        }
        Ok(line)
    }

    /// Sends one command line to a hardened Unix control socket and returns its reply.
    pub fn send_control_command(
        socket_path: &Path,
        command_line: &str,
    ) -> Result<String, KwinError> {
        validate_socket_path(socket_path)?;
        if command_line.len() > MAX_IPC_LINE_BYTES
            || command_line.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(KwinError::InvalidCommand("invalid control command line"));
        }
        let meta = fs::symlink_metadata(socket_path).map_err(|e| KwinError::Io(e.to_string()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(KwinError::InvalidPath(
                "control socket path must refer to a real Unix socket",
            ));
        }
        let mut stream =
            UnixStream::connect(socket_path).map_err(|e| KwinError::Io(e.to_string()))?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|e| KwinError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|e| KwinError::Io(e.to_string()))?;
        stream
            .write_all(command_line.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|e| KwinError::Io(e.to_string()))?;
        read_bounded_line(&mut stream, MAX_IPC_REPLY_BYTES)
    }
}

#[cfg(unix)]
pub use unix_ipc::{
    SocketGuard, bind_hardened_unix_socket, read_bounded_line, send_control_command,
};
