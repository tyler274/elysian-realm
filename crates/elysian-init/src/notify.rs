//! `NOTIFY_SOCKET` readiness, watchdog deadline, and bounded `FDSTORE` tracking.

use std::collections::BTreeSet;

use crate::{InitError, MAX_FDNAME_BYTES, MAX_FDSTORE, MAX_STATUS_BYTES};

/// Maximum accepted raw `NOTIFY_SOCKET` datagram payload in bytes.
pub const MAX_NOTIFY_PAYLOAD_BYTES: usize = 4_096;

/// Parsed fields from one `NOTIFY_SOCKET` datagram.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NotifyMessage {
    /// `READY=1`.
    pub ready: bool,
    /// `RELOADING=1`.
    pub reloading: bool,
    /// `STOPPING=1`.
    pub stopping: bool,
    /// `WATCHDOG=1`.
    pub watchdog: bool,
    /// `WATCHDOG_USEC=<us>`.
    pub watchdog_usec: Option<u64>,
    /// `MAINPID=<pid>`.
    pub main_pid: Option<u32>,
    /// `STATUS=<text>` (control bytes stripped, capped at [`MAX_STATUS_BYTES`]).
    pub status: Option<String>,
    /// `FDSTORE=1`.
    pub fdstore: bool,
    /// `FDSTOREREMOVE=1`.
    pub fdstore_remove: bool,
    /// `FDNAME=<name>`.
    pub fdname: Option<String>,
    /// `EXTEND_TIMEOUT_USEC=<us>`.
    pub extend_timeout_usec: Option<u64>,
    /// `ERRNO=<code>`.
    pub errno: Option<i32>,
}

/// Validate a descriptor name used in `FDNAME=` or `LISTEN_FDNAMES`.
pub fn validate_fd_name(name: &str) -> Result<(), InitError> {
    if name.is_empty() || name.len() > MAX_FDNAME_BYTES {
        return Err(InitError::InvalidFdName(name.to_string()));
    }
    if !name
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b':' && b != b'/')
    {
        return Err(InitError::InvalidFdName(name.to_string()));
    }
    Ok(())
}

/// Parse one line-delimited `NOTIFY_SOCKET` payload.
pub fn parse_notify_payload(raw: &str) -> Result<NotifyMessage, InitError> {
    if raw.len() > MAX_NOTIFY_PAYLOAD_BYTES {
        return Err(InitError::InvalidNotifyPayload("payload exceeds bound"));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(InitError::InvalidNotifyPayload("NUL byte in payload"));
    }

    let mut msg = NotifyMessage::default();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed
            .split_once('=')
            .ok_or(InitError::InvalidNotifyPayload("expected KEY=VALUE line"))?;
        match k {
            "READY" => msg.ready = v == "1",
            "RELOADING" => msg.reloading = v == "1",
            "STOPPING" => msg.stopping = v == "1",
            "WATCHDOG" => msg.watchdog = v == "1",
            "WATCHDOG_USEC" => {
                msg.watchdog_usec = Some(
                    v.parse::<u64>()
                        .map_err(|_| InitError::InvalidNotifyPayload("invalid WATCHDOG_USEC"))?,
                );
            }
            "MAINPID" => {
                let pid = v
                    .parse::<u32>()
                    .map_err(|_| InitError::InvalidNotifyPayload("invalid MAINPID"))?;
                if pid == 0 {
                    return Err(InitError::InvalidNotifyPayload("MAINPID must be nonzero"));
                }
                msg.main_pid = Some(pid);
            }
            "STATUS" => {
                msg.status = Some(sanitize_status(v));
            }
            "FDSTORE" => msg.fdstore = v == "1",
            "FDSTOREREMOVE" => msg.fdstore_remove = v == "1",
            "FDNAME" => {
                validate_fd_name(v)?;
                msg.fdname = Some(v.to_string());
            }
            "EXTEND_TIMEOUT_USEC" => {
                msg.extend_timeout_usec =
                    Some(v.parse::<u64>().map_err(|_| {
                        InitError::InvalidNotifyPayload("invalid EXTEND_TIMEOUT_USEC")
                    })?);
            }
            "ERRNO" => {
                msg.errno = Some(
                    v.parse::<i32>()
                        .map_err(|_| InitError::InvalidNotifyPayload("invalid ERRNO"))?,
                );
            }
            _ => {}
        }
    }
    Ok(msg)
}

fn sanitize_status(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_STATUS_BYTES));
    for ch in raw.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > MAX_STATUS_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// Per-service readiness, watchdog deadline, and bounded `FDSTORE` tracker.
#[derive(Clone, Debug, Default)]
pub struct NotifyTracker {
    /// Whether the service signaled `READY=1`.
    pub ready: bool,
    /// Latest sanitized `STATUS=` line.
    pub status: Option<String>,
    /// Configured watchdog interval in milliseconds.
    pub watchdog_interval_ms: Option<u64>,
    /// Monotonic timestamp (ms) of the last watchdog ping or start.
    pub last_watchdog_ms: u64,
    /// Stored descriptor names (capped at [`MAX_FDSTORE`]).
    fdstore: BTreeSet<String>,
}

impl NotifyTracker {
    /// Create a new tracker with optional watchdog interval in milliseconds.
    #[must_use]
    pub fn new(watchdog_interval_ms: Option<u64>, now_ms: u64) -> Self {
        Self {
            ready: false,
            status: None,
            watchdog_interval_ms,
            last_watchdog_ms: now_ms,
            fdstore: BTreeSet::new(),
        }
    }

    /// Apply a parsed [`NotifyMessage`] at monotonic timestamp `now_ms`.
    pub fn apply(&mut self, msg: &NotifyMessage, now_ms: u64) -> Result<(), InitError> {
        if msg.ready {
            self.ready = true;
        }
        if let Some(status) = &msg.status {
            self.status = Some(status.clone());
        }
        if let Some(us) = msg.watchdog_usec {
            self.watchdog_interval_ms = if us == 0 {
                None
            } else {
                Some(us.div_ceil(1_000))
            };
        }
        if msg.watchdog {
            self.last_watchdog_ms = now_ms;
        }
        if msg.fdstore_remove {
            if let Some(name) = &msg.fdname {
                self.fdstore.remove(name);
            }
        } else if msg.fdstore {
            let name = msg
                .fdname
                .clone()
                .ok_or_else(|| InitError::InvalidFdName("missing FDNAME".to_string()))?;
            self.store_fd(&name)?;
        }
        Ok(())
    }

    /// Store one named descriptor enforcing [`MAX_FDSTORE`].
    pub fn store_fd(&mut self, name: &str) -> Result<(), InitError> {
        validate_fd_name(name)?;
        if !self.fdstore.contains(name) && self.fdstore.len() >= MAX_FDSTORE {
            return Err(InitError::CapacityExceeded("FDSTORE"));
        }
        self.fdstore.insert(name.to_string());
        Ok(())
    }

    /// Number of stored descriptors.
    #[must_use]
    pub fn fdstore_len(&self) -> usize {
        self.fdstore.len()
    }

    /// Check whether the watchdog interval has expired at `now_ms`.
    #[must_use]
    pub fn is_watchdog_expired(&self, now_ms: u64) -> bool {
        match self.watchdog_interval_ms {
            Some(interval) if interval > 0 => {
                now_ms.saturating_sub(self.last_watchdog_ms) > interval
            }
            _ => false,
        }
    }
}
