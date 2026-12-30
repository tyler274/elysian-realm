//! `LISTEN_FDS` / `LISTEN_PID` / `LISTEN_FDNAMES` socket activation planner.

use crate::notify::validate_fd_name;
use crate::{InitError, MAX_LISTEN_FDS};

/// First file descriptor assigned to socket-activation listeners.
pub const SD_LISTEN_FDS_START: u32 = 3;

/// Environment variables passed to a socket-activated service child process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocketActivationPlan {
    /// Target child PID (`LISTEN_PID`).
    pub pid: u32,
    /// Number of consecutive descriptors starting at fd 3 (`LISTEN_FDS`).
    pub fd_count: usize,
    /// Colon-joined validated descriptor names (`LISTEN_FDNAMES`).
    pub fd_names: String,
}

impl SocketActivationPlan {
    /// Build a validated socket-activation environment plan.
    pub fn build(pid: u32, names: &[&str]) -> Result<Self, InitError> {
        if pid == 0 {
            return Err(InitError::InvalidNotifyPayload(
                "LISTEN_PID must be nonzero",
            ));
        }
        if names.len() > MAX_LISTEN_FDS {
            return Err(InitError::CapacityExceeded("LISTEN_FDS"));
        }
        for name in names {
            validate_fd_name(name)?;
        }
        Ok(Self {
            pid,
            fd_count: names.len(),
            fd_names: names.join(":"),
        })
    }

    /// Return the exact `(key, value)` environment variable pairs.
    #[must_use]
    pub fn env_pairs(&self) -> [(&'static str, String); 3] {
        [
            ("LISTEN_PID", self.pid.to_string()),
            ("LISTEN_FDS", self.fd_count.to_string()),
            ("LISTEN_FDNAMES", self.fd_names.clone()),
        ]
    }
}
