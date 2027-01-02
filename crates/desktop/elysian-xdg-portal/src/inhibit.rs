//! Bounded `org.freedesktop.portal.Inhibit` backend with optional hardened
//! Unix-socket forwarding to `elysian-logind`.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use crate::consent::validate_app_id;
use crate::{MAX_INHIBITORS, PortalError};

/// Inhibit logout flag (`1`).
pub const INHIBIT_LOGOUT: u32 = 1 << 0;
/// Inhibit user switch flag (`2`).
pub const INHIBIT_SWITCH: u32 = 1 << 1;
/// Inhibit suspend flag (`4`).
pub const INHIBIT_SUSPEND: u32 = 1 << 2;
/// Inhibit idle flag (`8`).
pub const INHIBIT_IDLE: u32 = 1 << 3;
/// Mask of all valid XDG inhibit flags.
pub const INHIBIT_ALL_MASK: u32 = INHIBIT_LOGOUT | INHIBIT_SWITCH | INHIBIT_SUSPEND | INHIBIT_IDLE;

/// Active inhibitor cookie record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InhibitorEntry {
    /// Monotonic inhibitor cookie.
    pub cookie: u64,
    /// Requesting `app_id`.
    pub app_id: String,
    /// Validated subset of [`INHIBIT_ALL_MASK`].
    pub flags: u32,
    /// Sanitized human-readable reason.
    pub reason: String,
}

/// Bounded inhibitor registry optionally forwarding locks to `elysian-logind`.
#[derive(Clone, Debug)]
pub struct InhibitBackend {
    items: BTreeMap<u64, InhibitorEntry>,
    next_cookie: u64,
    logind_socket: Option<PathBuf>,
}

impl InhibitBackend {
    /// Construct a new inhibitor backend with optional `elysian-logind` Unix socket.
    #[must_use]
    pub fn new(logind_socket: Option<PathBuf>) -> Self {
        Self {
            items: BTreeMap::new(),
            next_cookie: 1,
            logind_socket,
        }
    }

    /// Number of active inhibitors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Return `true` when no inhibitors are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Acquire an inhibitor cookie enforcing [`MAX_INHIBITORS`] and [`INHIBIT_ALL_MASK`].
    pub fn inhibit(
        &mut self,
        app_id: &str,
        flags: u32,
        reason: &str,
    ) -> Result<InhibitorEntry, PortalError> {
        validate_app_id(app_id)?;
        if flags == 0 || (flags & !INHIBIT_ALL_MASK) != 0 {
            return Err(PortalError::InvalidInput(format!(
                "invalid inhibit flags: {flags:#x}"
            )));
        }
        if self.items.len() >= MAX_INHIBITORS {
            return Err(PortalError::CapacityExceeded("MAX_INHIBITORS"));
        }
        let cookie = self.next_cookie;
        self.next_cookie = self.next_cookie.saturating_add(1);
        let clean_reason: String = reason
            .chars()
            .filter(|c| (*c as u32) >= 0x20 && (*c as u32) != 0x7f)
            .take(128)
            .collect();
        let entry = InhibitorEntry {
            cookie,
            app_id: app_id.to_string(),
            flags,
            reason: clean_reason,
        };
        if let Some(sock) = &self.logind_socket {
            forward_to_logind(sock, &format!("inhibit {app_id} {flags} {cookie}"))?;
        }
        self.items.insert(cookie, entry.clone());
        Ok(entry)
    }

    /// Release an active inhibitor cookie.
    pub fn uninhibit(&mut self, cookie: u64) -> Result<InhibitorEntry, PortalError> {
        let entry = self
            .items
            .remove(&cookie)
            .ok_or_else(|| PortalError::NotFound(format!("inhibitor {cookie}")))?;
        if let Some(sock) = &self.logind_socket {
            let _ = forward_to_logind(sock, &format!("release-inhibit {cookie}"));
        }
        Ok(entry)
    }
}

#[cfg(unix)]
fn forward_to_logind(sock_path: &Path, line: &str) -> Result<(), PortalError> {
    let meta = fs::symlink_metadata(sock_path)
        .map_err(|err| PortalError::Io(format!("logind socket stat failed: {err}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(PortalError::PathRejected(
            "logind socket is symlink or non-socket".into(),
        ));
    }
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|err| PortalError::Io(format!("logind connect failed: {err}")))?;
    let timeout = Duration::from_secs(1);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(line.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|err| PortalError::Io(format!("logind write failed: {err}")))?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    let _ = reader.read_line(&mut reply);
    Ok(())
}

#[cfg(not(unix))]
fn forward_to_logind(_sock_path: &Path, _line: &str) -> Result<(), PortalError> {
    Err(PortalError::Io("unix sockets unavailable".into()))
}
