//! Pure-safe `sd_login_*` session, seat, unit, and slice query snapshot model.

use std::collections::BTreeMap;

use crate::ClientError;

/// Maximum tracked login sessions (`CWE-400`).
pub const MAX_SESSIONS: usize = 128;
/// Maximum tracked login seats (`CWE-400`).
pub const MAX_SEATS: usize = 16;

/// Metadata describing one user login session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    /// Session identifier (e.g. `"c1"`).
    pub id: String,
    /// Owning UID.
    pub uid: u32,
    /// Leader/member PID.
    pub pid: u32,
    /// Owning systemd unit name (e.g. `"session-c1.scope"`).
    pub unit: String,
    /// Owning slice name (e.g. `"user-1000.slice"`).
    pub slice: String,
    /// Whether this session is currently active.
    pub active: bool,
}

/// Metadata describing one login seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatInfo {
    /// Seat identifier (e.g. `"seat0"`).
    pub id: String,
    /// Whether this seat supports graphical compositors.
    pub can_graphical: bool,
}

/// In-memory `sd_login_*` state snapshot.
#[derive(Clone, Debug, Default)]
pub struct LoginSnapshot {
    sessions: BTreeMap<String, SessionInfo>,
    pid_to_session: BTreeMap<u32, String>,
    seats: BTreeMap<String, SeatInfo>,
}

impl LoginSnapshot {
    /// Creates an empty login snapshot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            pid_to_session: BTreeMap::new(),
            seats: BTreeMap::new(),
        }
    }

    /// Registers a session entry, enforcing [`MAX_SESSIONS`].
    pub fn register_session(&mut self, info: SessionInfo) -> Result<(), ClientError> {
        if info.id.is_empty() || info.pid == 0 {
            return Err(ClientError::InvalidInput("invalid session id or pid"));
        }
        if !self.sessions.contains_key(&info.id) && self.sessions.len() >= MAX_SESSIONS {
            return Err(ClientError::LimitExceeded("session limit exceeded"));
        }
        self.pid_to_session.insert(info.pid, info.id.clone());
        self.sessions.insert(info.id.clone(), info);
        Ok(())
    }

    /// Registers a seat entry, enforcing [`MAX_SEATS`].
    pub fn register_seat(&mut self, info: SeatInfo) -> Result<(), ClientError> {
        if info.id.is_empty() {
            return Err(ClientError::InvalidInput("empty seat id"));
        }
        if !self.seats.contains_key(&info.id) && self.seats.len() >= MAX_SEATS {
            return Err(ClientError::LimitExceeded("seat limit exceeded"));
        }
        self.seats.insert(info.id.clone(), info);
        Ok(())
    }

    /// Returns the session id for `pid` (`sd_pid_get_session`).
    #[must_use]
    pub fn pid_get_session(&self, pid: u32) -> Option<&str> {
        self.pid_to_session.get(&pid).map(String::as_str)
    }

    /// Returns the owning unit name for `pid` (`sd_pid_get_unit`).
    #[must_use]
    pub fn pid_get_unit(&self, pid: u32) -> Option<&str> {
        let sid = self.pid_to_session.get(&pid)?;
        self.sessions.get(sid).map(|s| s.unit.as_str())
    }

    /// Returns the owning slice name for `pid` (`sd_pid_get_slice`).
    #[must_use]
    pub fn pid_get_slice(&self, pid: u32) -> Option<&str> {
        let sid = self.pid_to_session.get(&pid)?;
        self.sessions.get(sid).map(|s| s.slice.as_str())
    }

    /// Returns whether `session` is currently active (`sd_session_is_active`).
    #[must_use]
    pub fn session_is_active(&self, session: &str) -> Option<bool> {
        self.sessions.get(session).map(|s| s.active)
    }

    /// Returns whether `seat` supports graphical sessions (`sd_seat_can_graphical`).
    #[must_use]
    pub fn seat_can_graphical(&self, seat: &str) -> Option<bool> {
        self.seats.get(seat).map(|s| s.can_graphical)
    }

    /// Lists all active session identifiers (`sd_get_sessions`).
    #[must_use]
    pub fn get_sessions(&self) -> Vec<&str> {
        self.sessions.keys().map(String::as_str).collect()
    }

    /// Returns metadata for `session`, if registered.
    #[must_use]
    pub fn session_info(&self, session: &str) -> Option<&SessionInfo> {
        self.sessions.get(session)
    }

    /// Returns metadata for `seat`, if registered.
    #[must_use]
    pub fn seat_info(&self, seat: &str) -> Option<&SeatInfo> {
        self.seats.get(seat)
    }

    /// Returns whether `uid` owns any registered session.
    #[must_use]
    pub fn uid_has_session(&self, uid: u32) -> Option<bool> {
        let any = self.sessions.values().any(|s| s.uid == uid);
        if !any {
            return None;
        }
        Some(self.sessions.values().any(|s| s.uid == uid && s.active))
    }
}
