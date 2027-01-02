//! Hardened `elysian-dm` Unix domain socket IPC client.
//! Never includes credentials in error strings or debug output.

use std::fmt;
#[cfg(unix)]
use std::fs;
use std::io;
use std::path::{Component, Path};
use std::time::Duration;

use crate::secret::{SecretBuffer, zeroize_bytes};
#[cfg(unix)]
use crate::state::PowerAction;

/// Default `elysian-dm` Unix domain socket path.
pub const DEFAULT_DM_SOCKET_PATH: &str = "/run/elysian-dm/dm.sock";
/// Maximum Unix `sun_path` length excluding NUL terminator.
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
/// Maximum response size accepted from `elysian-dm`.
pub const MAX_DM_RESPONSE_BYTES: usize = 16 * 1024;
/// Default socket read/write timeout.
pub const DEFAULT_DM_TIMEOUT: Duration = Duration::from_secs(2);

/// Errors returned by the hardened `elysian-dm` IPC client.
#[derive(Debug)]
pub enum DmClientError {
    /// Underlying socket I/O error.
    Io(io::Error),
    /// Socket path failed validation or target is a symlink/non-socket.
    InvalidSocket(&'static str),
    /// Caller-supplied username, session, or credential failed sanitization.
    InvalidInput(&'static str),
    /// Server response was oversized, invalid UTF-8, or returned an error.
    Protocol(&'static str),
}

impl fmt::Display for DmClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "dm IPC I/O error: {err}"),
            Self::InvalidSocket(msg) => write!(f, "invalid dm socket: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid dm input: {msg}"),
            Self::Protocol(msg) => write!(f, "dm protocol error: {msg}"),
        }
    }
}

impl std::error::Error for DmClientError {}

impl From<io::Error> for DmClientError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Validate a Unix socket path for absoluteness, length, NUL bytes, and `..`.
pub fn validate_dm_socket_path(path: &Path) -> Result<(), DmClientError> {
    let raw = path
        .as_os_str()
        .to_str()
        .ok_or(DmClientError::InvalidSocket("socket path must be UTF-8"))?;
    if raw.is_empty() {
        return Err(DmClientError::InvalidSocket("socket path is empty"));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DmClientError::InvalidSocket(
            "socket path contains control bytes",
        ));
    }
    if raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(DmClientError::InvalidSocket(
            "socket path exceeds sun_path limit",
        ));
    }
    if !path.is_absolute() {
        return Err(DmClientError::InvalidSocket("socket path must be absolute"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(DmClientError::InvalidSocket("socket path contains '..'"));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_token(raw: &str, max_len: usize) -> Result<(), DmClientError> {
    if raw.is_empty() || raw.len() > max_len {
        return Err(DmClientError::InvalidInput("token length out of bounds"));
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'"')
    {
        return Err(DmClientError::InvalidInput(
            "token contains whitespace or forbidden characters",
        ));
    }
    Ok(())
}

/// Request `elysian-dm` over a hardened Unix stream socket and return the
/// bounded UTF-8 response line. Zeroizes request bytes before returning.
#[cfg(unix)]
pub fn send_dm_bytes(
    socket_path: &Path,
    mut payload: Vec<u8>,
    timeout: Duration,
) -> Result<String, DmClientError> {
    use std::io::{Read, Write};
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;

    let result = (|| -> Result<String, DmClientError> {
        validate_dm_socket_path(socket_path)?;
        let meta = fs::symlink_metadata(socket_path)?;
        if meta.file_type().is_symlink() {
            return Err(DmClientError::InvalidSocket("socket path is a symlink"));
        }
        if !meta.file_type().is_socket() {
            return Err(DmClientError::InvalidSocket("target is not a Unix socket"));
        }

        let mut stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.write_all(&payload)?;
        stream.write_all(b"\n")?;
        stream.flush()?;

        let mut resp = Vec::with_capacity(256);
        let mut limited = Read::take(
            &mut stream,
            (MAX_DM_RESPONSE_BYTES as u64).saturating_add(1),
        );
        limited.read_to_end(&mut resp)?;
        if resp.len() > MAX_DM_RESPONSE_BYTES {
            return Err(DmClientError::Protocol("dm response exceeds size limit"));
        }
        let text = std::str::from_utf8(&resp)
            .map_err(|_| DmClientError::Protocol("non-UTF-8 dm response"))?;
        Ok(text.trim_end_matches(['\r', '\n']).to_string())
    })();

    zeroize_bytes(&mut payload);
    result
}

/// Request `elysian-dm` `status`.
#[cfg(unix)]
pub fn status(socket_path: &Path, timeout: Duration) -> Result<String, DmClientError> {
    send_dm_bytes(socket_path, b"status".to_vec(), timeout)
}

/// Request `elysian-dm` `list-users`.
#[cfg(unix)]
pub fn list_users(socket_path: &Path, timeout: Duration) -> Result<String, DmClientError> {
    send_dm_bytes(socket_path, b"list-users".to_vec(), timeout)
}

/// Request `elysian-dm` `list-sessions`.
#[cfg(unix)]
pub fn list_sessions(socket_path: &Path, timeout: Duration) -> Result<String, DmClientError> {
    send_dm_bytes(socket_path, b"list-sessions".to_vec(), timeout)
}

/// Submit an `authenticate` command without ever logging or leaking `secret`.
#[cfg(unix)]
pub fn authenticate(
    socket_path: &Path,
    username: &str,
    secret: &SecretBuffer,
    timeout: Duration,
) -> Result<String, DmClientError> {
    validate_token(username, 64)?;
    let secret_bytes = secret.as_bytes();
    if secret_bytes.is_empty() {
        return Err(DmClientError::InvalidInput("empty credential"));
    }
    if secret_bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(DmClientError::InvalidInput(
            "credential contains control bytes",
        ));
    }
    let mut payload = Vec::with_capacity(14 + username.len() + secret_bytes.len());
    payload.extend_from_slice(b"authenticate ");
    payload.extend_from_slice(username.as_bytes());
    payload.push(b' ');
    payload.extend_from_slice(secret_bytes);
    send_dm_bytes(socket_path, payload, timeout)
}

/// Submit a `launch-session` command for a validated user and session ID.
#[cfg(unix)]
pub fn launch_session(
    socket_path: &Path,
    username: &str,
    session_id: &str,
    timeout: Duration,
) -> Result<String, DmClientError> {
    validate_token(username, 64)?;
    validate_token(session_id, 64)?;
    let mut payload = Vec::with_capacity(16 + username.len() + session_id.len());
    payload.extend_from_slice(b"launch-session ");
    payload.extend_from_slice(username.as_bytes());
    payload.push(b' ');
    payload.extend_from_slice(session_id.as_bytes());
    send_dm_bytes(socket_path, payload, timeout)
}

/// Submit a `power-action` command to `elysian-dm`.
#[cfg(unix)]
pub fn power_action(
    socket_path: &Path,
    action: PowerAction,
    timeout: Duration,
) -> Result<String, DmClientError> {
    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(b"power-action ");
    payload.extend_from_slice(action.as_wire_str().as_bytes());
    send_dm_bytes(socket_path, payload, timeout)
}

/// Structured result produced by headless `elysian-greeter --self-check`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GreeterSelfCheck {
    /// True when every self-check invariant passed.
    pub ok: bool,
    /// True when DM socket path hygiene passed positive and negative checks.
    pub socket_hygiene: bool,
    /// True when IPC framing bounds and defaults passed validation.
    pub ipc_framing: bool,
    /// True when credential redaction, validation, and zeroization passed.
    pub secret_zeroization: bool,
    /// True when one headless draw list and glyph atlas built and verified.
    pub headless_frame: bool,
    /// Validated theme name.
    pub theme: String,
    /// Draw-list command count emitted during headless check.
    pub draw_commands: usize,
    /// Glyph atlas entry count emitted during headless check.
    pub glyphs: usize,
    /// Total passing assertions.
    pub checks_passed: usize,
    /// Total failing assertions.
    pub checks_failed: usize,
}

impl GreeterSelfCheck {
    /// Serialize the self-check result as compact RFC-8259 JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut safe_theme = String::with_capacity(self.theme.len());
        for ch in self.theme.chars() {
            match ch {
                '"' => safe_theme.push_str("\\\""),
                '\\' => safe_theme.push_str("\\\\"),
                c if (c as u32) < 0x20 || c as u32 == 0x7f => {}
                c => safe_theme.push(c),
            }
        }
        format!(
            "{{\"schema\":\"elysian-greeter-self-check/v1\",\"ok\":{},\"socket_hygiene\":{},\"ipc_framing\":{},\"secret_zeroization\":{},\"headless_frame\":{},\"theme\":\"{safe_theme}\",\"draw_commands\":{},\"glyphs\":{},\"checks_passed\":{},\"checks_failed\":{}}}",
            self.ok,
            self.socket_hygiene,
            self.ipc_framing,
            self.secret_zeroization,
            self.headless_frame,
            self.draw_commands,
            self.glyphs,
            self.checks_passed,
            self.checks_failed
        )
    }
}

/// Run headless greeter verification covering socket hygiene, IPC framing bounds,
/// credential zeroization, and draw-list generation without a display server.
#[must_use]
pub fn run_self_check(
    dm_socket: &Path,
    theme: &crate::theme::ThemeManifest,
    width: u32,
    height: u32,
    scale_percent: u16,
    high_contrast: bool,
) -> GreeterSelfCheck {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut record = |cond: bool| {
        if cond {
            passed = passed.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
        cond
    };

    let too_long = format!("/{}", "d".repeat(MAX_UNIX_SOCKET_PATH_BYTES));
    let socket_hygiene = record(validate_dm_socket_path(dm_socket).is_ok())
        && record(validate_dm_socket_path(Path::new("relative.sock")).is_err())
        && record(validate_dm_socket_path(Path::new("/a/../b.sock")).is_err())
        && record(validate_dm_socket_path(Path::new("/run/bad\nsock")).is_err())
        && record(validate_dm_socket_path(Path::new(&too_long)).is_err());

    let ipc_framing = record(MAX_UNIX_SOCKET_PATH_BYTES == 107)
        && record(MAX_DM_RESPONSE_BYTES > 0)
        && record(DEFAULT_DM_TIMEOUT > Duration::ZERO)
        && record(validate_dm_socket_path(Path::new(DEFAULT_DM_SOCKET_PATH)).is_ok());

    let mut sec = SecretBuffer::new();
    let pushed = sec.push_str("synthetic-check-secret").is_ok();
    let dbg_redacted = format!("{sec:?}").contains("REDACTED")
        && !format!("{sec:?}").contains("synthetic-check-secret");
    let disp_redacted = format!("{sec}") == "[REDACTED]";
    let ctrl_rejected = sec.push_str("bad\nctrl").is_err();
    let cap_rejected = sec
        .push_str(&"x".repeat(crate::MAX_PASSWORD_BYTES + 1))
        .is_err();
    sec.clear();
    let cleared = sec.is_empty() && sec.len() == 0;
    let mut raw = [0xAAu8; 16];
    zeroize_bytes(&mut raw);
    let raw_zeroed = raw.iter().all(|&b| b == 0);
    let secret_zeroization = record(pushed)
        && record(dbg_redacted)
        && record(disp_redacted)
        && record(ctrl_rejected)
        && record(cap_rejected)
        && record(cleared)
        && record(raw_zeroed);

    let mut state = crate::state::GreeterState::new(
        vec![crate::state::UserItem {
            username: "elysian".to_string(),
            display_name: "Elysian User".to_string(),
        }],
        vec![crate::state::SessionItem {
            id: "elysian-kwin".to_string(),
            label: "Elysian KWin (Wayland)".to_string(),
        }],
    );
    state.set_high_contrast(high_contrast);
    let layout = crate::state::compute_layout(width, height, scale_percent);
    let atlas = crate::render::GlyphAtlas::build_ascii(theme.font_size_px);
    let list = crate::render::build_draw_list(&state, theme, &layout);
    let headless_frame = record(crate::render::verify_draw_list(&list).is_ok());

    GreeterSelfCheck {
        ok: failed == 0,
        socket_hygiene,
        ipc_framing,
        secret_zeroization,
        headless_frame,
        theme: theme.name.clone(),
        draw_commands: list.commands.len(),
        glyphs: atlas.entries.len(),
        checks_passed: passed,
        checks_failed: failed,
    }
}
