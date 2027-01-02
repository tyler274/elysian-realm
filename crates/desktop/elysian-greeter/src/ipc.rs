//! Hardened `elysian-dm` Unix domain socket IPC client.
//! Never includes credentials in error strings or debug output.

use std::fmt;
#[cfg(unix)]
use std::fs;
use std::io;
use std::path::{Component, Path};
use std::time::Duration;

#[cfg(unix)]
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
