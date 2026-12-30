//! Pure-safe `sd_listen_fds`, `sd_listen_fds_with_names`, and descriptor checks.

use crate::ClientError;

/// Starting file descriptor number defined by the systemd socket activation protocol.
pub const SD_LISTEN_FDS_START: i32 = 3;
/// Maximum number of passed listening file descriptors accepted (`CWE-400`).
pub const MAX_LISTEN_FDS: usize = 64;

/// Descriptor kind metadata attached to a socket-activated fd.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenFdKind {
    /// Named pipe / FIFO (`sd_is_fifo`).
    Fifo,
    /// Stream socket (`SOCK_STREAM`).
    SocketStream,
    /// Datagram socket (`SOCK_DGRAM`).
    SocketDgram,
    /// Other special file descriptor.
    Special,
}

/// One socket-activated descriptor entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenFdEntry {
    /// File descriptor number (`>= SD_LISTEN_FDS_START`).
    pub fd: i32,
    /// Optional `LISTEN_FDNAMES` label.
    pub name: String,
    /// Descriptor classification.
    pub kind: ListenFdKind,
}

/// Parses and validates `LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES` environment values.
pub fn parse_listen_env(
    current_pid: u32,
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    listen_fdnames: Option<&str>,
) -> Result<Vec<ListenFdEntry>, ClientError> {
    let Some(pid_s) = listen_pid else {
        return Ok(Vec::new());
    };
    let pid = pid_s
        .parse::<u32>()
        .map_err(|_| ClientError::InvalidInput("invalid LISTEN_PID"))?;
    if pid == 0 || pid != current_pid {
        return Ok(Vec::new());
    }
    let Some(fds_s) = listen_fds else {
        return Ok(Vec::new());
    };
    let count = fds_s
        .parse::<usize>()
        .map_err(|_| ClientError::InvalidInput("invalid LISTEN_FDS"))?;
    if count > MAX_LISTEN_FDS {
        return Err(ClientError::LimitExceeded(
            "LISTEN_FDS exceeds MAX_LISTEN_FDS",
        ));
    }
    let names: Vec<&str> = listen_fdnames
        .map(|s| s.split(':').collect())
        .unwrap_or_default();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let fd = SD_LISTEN_FDS_START
            .checked_add(i as i32)
            .ok_or(ClientError::LimitExceeded("fd number overflow"))?;
        let name = names.get(i).copied().unwrap_or("unknown");
        if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ClientError::InvalidInput("control byte in LISTEN_FDNAMES"));
        }
        out.push(ListenFdEntry {
            fd,
            name: name.to_owned(),
            kind: ListenFdKind::SocketStream,
        });
    }
    Ok(out)
}

/// Returns `true` when `fd` matches a valid `LISTEN_FDS` slot with `expected_kind`.
#[must_use]
pub fn is_fd_kind(entries: &[ListenFdEntry], fd: i32, expected_kind: ListenFdKind) -> bool {
    if fd < SD_LISTEN_FDS_START {
        return false;
    }
    entries
        .iter()
        .any(|e| e.fd == fd && e.kind == expected_kind)
}
