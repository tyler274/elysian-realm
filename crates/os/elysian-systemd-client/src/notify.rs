//! Pure-safe `sd_notify`, `sd_pid_notify`, and `sd_notify_barrier` client model.

use crate::ClientError;

/// Maximum permitted `sd_notify` payload size in bytes (`CWE-400`).
pub const MAX_NOTIFY_BYTES: usize = 4_096;

/// Parsed fields of a validated `sd_notify` message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotifyMessage {
    /// Service reported `READY=1`.
    pub ready: bool,
    /// Service reported `RELOADING=1`.
    pub reloading: bool,
    /// Service reported `STOPPING=1`.
    pub stopping: bool,
    /// Service sent `WATCHDOG=1`.
    pub watchdog: bool,
    /// Optional `STATUS=...` summary.
    pub status: Option<String>,
    /// Optional `MAINPID=...` value (`> 0`).
    pub main_pid: Option<u32>,
    /// Optional `ERRNO=...` code.
    pub errno: Option<i32>,
    /// Optional `BUSERROR=...` name.
    pub bus_error: Option<String>,
    /// Optional `MONOTONIC_USEC=...` timestamp.
    pub monotonic_usec: Option<u64>,
}

/// Validates and parses a newline-separated `sd_notify` state payload.
pub fn parse_notify_state(state: &str) -> Result<NotifyMessage, ClientError> {
    if state.is_empty() {
        return Err(ClientError::InvalidInput("empty notify state"));
    }
    if state.len() > MAX_NOTIFY_BYTES {
        return Err(ClientError::LimitExceeded("notify state exceeds limit"));
    }
    if state.as_bytes().contains(&0) {
        return Err(ClientError::InvalidInput("NUL byte in notify state"));
    }
    let mut msg = NotifyMessage::default();
    for line in state.split('\n') {
        if line.is_empty() {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(ClientError::InvalidInput("notify line missing '='"));
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(ClientError::InvalidInput("invalid notify key"));
        }
        match key {
            "READY" => msg.ready = val == "1",
            "RELOADING" => msg.reloading = val == "1",
            "STOPPING" => msg.stopping = val == "1",
            "WATCHDOG" => msg.watchdog = val == "1",
            "STATUS" => {
                if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(ClientError::InvalidInput("control byte in STATUS"));
                }
                msg.status = Some(val.to_owned());
            }
            "MAINPID" => {
                let pid = val
                    .parse::<u32>()
                    .map_err(|_| ClientError::InvalidInput("invalid MAINPID"))?;
                if pid == 0 {
                    return Err(ClientError::InvalidInput("MAINPID must be non-zero"));
                }
                msg.main_pid = Some(pid);
            }
            "ERRNO" => {
                let code = val
                    .parse::<i32>()
                    .map_err(|_| ClientError::InvalidInput("invalid ERRNO"))?;
                msg.errno = Some(code);
            }
            "BUSERROR" => {
                if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(ClientError::InvalidInput("control byte in BUSERROR"));
                }
                msg.bus_error = Some(val.to_owned());
            }
            "MONOTONIC_USEC" => {
                let us = val
                    .parse::<u64>()
                    .map_err(|_| ClientError::InvalidInput("invalid MONOTONIC_USEC"))?;
                msg.monotonic_usec = Some(us);
            }
            _ => {}
        }
    }
    Ok(msg)
}

/// In-memory `sd_notify` client recording validated notifications and barriers.
#[derive(Clone, Debug, Default)]
pub struct NotifyClient {
    /// Total accepted notifications.
    pub sent_count: u64,
    /// Last validated notification message.
    pub last_message: Option<NotifyMessage>,
    /// Last sender PID (`0` means self).
    pub last_pid: u32,
    /// Monotonic barrier sequence counter.
    pub barrier_seq: u64,
    /// Simulated socket path (cleared when `unset_environment` is true).
    pub socket_env: Option<String>,
}

impl NotifyClient {
    /// Sends a validated `sd_notify` state payload (`pid = 0` means self).
    pub fn sd_pid_notify(
        &mut self,
        pid: u32,
        unset_environment: bool,
        state: &str,
    ) -> Result<bool, ClientError> {
        let parsed = parse_notify_state(state)?;
        if unset_environment {
            self.socket_env = None;
        }
        self.last_pid = pid;
        self.last_message = Some(parsed);
        self.sent_count = self.sent_count.saturating_add(1);
        Ok(true)
    }

    /// Convenience wrapper matching `sd_notify(unset_environment, state)`.
    pub fn sd_notify(&mut self, unset_environment: bool, state: &str) -> Result<bool, ClientError> {
        self.sd_pid_notify(0, unset_environment, state)
    }

    /// Advances the synchronization barrier (`sd_notify_barrier`).
    pub fn sd_notify_barrier(&mut self, unset_environment: bool, _timeout_usec: u64) -> bool {
        if unset_environment {
            self.socket_env = None;
        }
        self.barrier_seq = self.barrier_seq.saturating_add(1);
        true
    }
}
