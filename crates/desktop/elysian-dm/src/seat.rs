//! Bounded VT and seat session manager for `elysian-dm` (`DAB-3663`).

use std::fmt;

use crate::MAX_SESSIONS;
use crate::sessions::SessionKind;

/// Minimum allowed Linux virtual terminal number.
pub const MIN_VT: u32 = 1;

/// Maximum allowed Linux virtual terminal number.
pub const MAX_VT: u32 = 63;

/// Default greeter virtual terminal number.
pub const DEFAULT_VT: u32 = 2;

/// Maximum seat name length in bytes.
pub const MAX_SEAT_NAME_BYTES: usize = 64;

/// Lifecycle state of a registered display session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Registered and awaiting compositor startup.
    Starting,
    /// Actively attached to its seat and VT.
    Active,
    /// Tearing down and releasing resources.
    Closing,
}

/// Active or starting display session tracked by [`SeatManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedSession {
    /// Monotonic session identifier assigned by the manager.
    pub id: u64,
    /// Authenticated username owning the session.
    pub user: String,
    /// Seat identifier (for example `seat0`).
    pub seat: String,
    /// Assigned virtual terminal (`MIN_VT..=MAX_VT`).
    pub vt: u32,
    /// Selected desktop session id.
    pub session_id: String,
    /// Display protocol kind.
    pub kind: SessionKind,
    /// Current lifecycle state.
    pub state: SessionState,
    /// Optional child process id when spawned.
    pub pid: Option<u32>,
}

/// Errors returned by [`SeatManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeatError {
    /// Requested VT is outside `MIN_VT..=MAX_VT`.
    InvalidVt(u32),
    /// Requested VT is already assigned to another session.
    VtInUse(u32),
    /// No free VT remains in `MIN_VT..=MAX_VT`.
    NoFreeVt,
    /// Seat name failed validation.
    InvalidSeat(String),
    /// Bounded session table reached [`MAX_SESSIONS`].
    CapacityExceeded,
    /// Referenced managed session was not found.
    NotFound(u64),
    /// Monotonic session id counter overflowed.
    IdOverflow,
}

impl fmt::Display for SeatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVt(vt) => write!(f, "VT {vt} is outside {MIN_VT}..={MAX_VT}"),
            Self::VtInUse(vt) => write!(f, "VT {vt} is already in use"),
            Self::NoFreeVt => write!(f, "no free virtual terminal available"),
            Self::InvalidSeat(seat) => write!(f, "invalid seat name: {seat}"),
            Self::CapacityExceeded => write!(f, "session limit reached ({MAX_SESSIONS})"),
            Self::NotFound(id) => write!(f, "managed session {id} not found"),
            Self::IdOverflow => write!(f, "session identifier overflow"),
        }
    }
}

/// Returns `true` when `vt` lies within [`MIN_VT`]`..=`[`MAX_VT`].
#[must_use]
pub const fn is_valid_vt(vt: u32) -> bool {
    vt >= MIN_VT && vt <= MAX_VT
}

/// Validates a seat identifier (`[A-Za-z0-9_-]`, 1..=`MAX_SEAT_NAME_BYTES`).
#[must_use]
pub fn is_valid_seat_name(seat: &str) -> bool {
    let bytes = seat.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SEAT_NAME_BYTES {
        return false;
    }
    if bytes[0] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

/// Tracks active display sessions, seat bindings, and VT allocations.
#[derive(Debug, Default)]
pub struct SeatManager {
    next_id: u64,
    sessions: Vec<ManagedSession>,
}

impl SeatManager {
    /// Creates an empty seat manager starting at session id `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            sessions: Vec::new(),
        }
    }

    /// Returns `true` if `vt` is currently allocated to any tracked session.
    #[must_use]
    pub fn is_vt_in_use(&self, vt: u32) -> bool {
        self.sessions.iter().any(|s| s.vt == vt)
    }

    /// Allocates `preferred` if valid and unused, otherwise the first free VT.
    pub fn allocate_vt(&self, preferred: Option<u32>) -> Result<u32, SeatError> {
        if let Some(vt) = preferred {
            if !is_valid_vt(vt) {
                return Err(SeatError::InvalidVt(vt));
            }
            if self.is_vt_in_use(vt) {
                return Err(SeatError::VtInUse(vt));
            }
            return Ok(vt);
        }
        for vt in MIN_VT..=MAX_VT {
            if !self.is_vt_in_use(vt) {
                return Ok(vt);
            }
        }
        Err(SeatError::NoFreeVt)
    }

    /// Registers a new managed session on `seat` and `vt`.
    pub fn register_session(
        &mut self,
        user: &str,
        seat: &str,
        vt: u32,
        session_id: &str,
        kind: SessionKind,
        pid: Option<u32>,
    ) -> Result<u64, SeatError> {
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(SeatError::CapacityExceeded);
        }
        if !is_valid_seat_name(seat) {
            return Err(SeatError::InvalidSeat(seat.to_owned()));
        }
        if !is_valid_vt(vt) {
            return Err(SeatError::InvalidVt(vt));
        }
        if self.is_vt_in_use(vt) {
            return Err(SeatError::VtInUse(vt));
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(SeatError::IdOverflow)?;
        self.sessions.push(ManagedSession {
            id,
            user: user.to_owned(),
            seat: seat.to_owned(),
            vt,
            session_id: session_id.to_owned(),
            kind,
            state: SessionState::Starting,
            pid,
        });
        Ok(id)
    }

    /// Marks session `id` active on its seat.
    pub fn activate_session(&mut self, id: u64) -> Result<(), SeatError> {
        let seat = self
            .sessions
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.seat.clone())
            .ok_or(SeatError::NotFound(id))?;
        for session in &mut self.sessions {
            if session.seat == seat {
                if session.id == id {
                    session.state = SessionState::Active;
                } else if session.state == SessionState::Active {
                    session.state = SessionState::Starting;
                }
            }
        }
        Ok(())
    }

    /// Removes session `id`, freeing its VT for subsequent sessions.
    pub fn close_session(&mut self, id: u64) -> Result<ManagedSession, SeatError> {
        let pos = self
            .sessions
            .iter()
            .position(|s| s.id == id)
            .ok_or(SeatError::NotFound(id))?;
        let mut removed = self.sessions.remove(pos);
        removed.state = SessionState::Closing;
        Ok(removed)
    }

    /// Returns all registered sessions.
    #[must_use]
    pub fn sessions(&self) -> &[ManagedSession] {
        &self.sessions
    }

    /// Returns the currently active session on `seat`, if any.
    #[must_use]
    pub fn active_for_seat(&self, seat: &str) -> Option<&ManagedSession> {
        self.sessions
            .iter()
            .find(|s| s.seat == seat && s.state == SessionState::Active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_activates_and_releases_vts() {
        let mut mgr = SeatManager::new();
        assert_eq!(mgr.allocate_vt(Some(0)), Err(SeatError::InvalidVt(0)));
        assert_eq!(mgr.allocate_vt(Some(64)), Err(SeatError::InvalidVt(64)));
        let vt = mgr.allocate_vt(Some(2)).expect("vt 2");
        let s1 = mgr
            .register_session(
                "alice",
                "seat0",
                vt,
                "elysian-kwin",
                SessionKind::Wayland,
                None,
            )
            .expect("register s1");
        assert_eq!(mgr.allocate_vt(Some(2)), Err(SeatError::VtInUse(2)));
        mgr.activate_session(s1).expect("activate");
        assert_eq!(mgr.active_for_seat("seat0").map(|s| s.id), Some(s1));

        let closed = mgr.close_session(s1).expect("close");
        assert_eq!(closed.state, SessionState::Closing);
        assert!(!mgr.is_vt_in_use(2));
        assert_eq!(mgr.allocate_vt(Some(2)), Ok(2));
    }

    #[test]
    fn enforces_max_sessions_bound() {
        let mut mgr = SeatManager::new();
        for idx in 0..MAX_SESSIONS {
            let vt = (idx as u32) + MIN_VT;
            mgr.register_session("alice", "seat0", vt, "kwin", SessionKind::Wayland, None)
                .expect("within limit");
        }
        assert_eq!(
            mgr.register_session("alice", "seat0", 40, "kwin", SessionKind::Wayland, None),
            Err(SeatError::CapacityExceeded)
        );
    }
}
