//! Clean-room pure-safe seat, session, and inhibitor state machine.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[cfg(kani)]
mod kani_proofs;

#[cfg(not(kani))]
pub mod ipc;

/// Maximum number of tracked seats.
pub const MAX_SEATS: usize = 16;

/// Maximum number of concurrent tracked sessions.
pub const MAX_SESSIONS: usize = 256;

/// Maximum number of concurrent inhibitor locks.
pub const MAX_INHIBITORS: usize = 128;

/// `InhibitWhat` bit: system shutdown/reboot.
pub const INHIBIT_SHUTDOWN: u8 = 1 << 0;
/// `InhibitWhat` bit: suspend/hibernate.
pub const INHIBIT_SLEEP: u8 = 1 << 1;
/// `InhibitWhat` bit: idle timeout action.
pub const INHIBIT_IDLE: u8 = 1 << 2;
/// `InhibitWhat` bit: hardware power key.
pub const INHIBIT_HANDLE_POWER_KEY: u8 = 1 << 3;
/// All valid `InhibitWhat` bits.
pub const INHIBIT_ALL: u8 =
    INHIBIT_SHUTDOWN | INHIBIT_SLEEP | INHIBIT_IDLE | INHIBIT_HANDLE_POWER_KEY;

/// Errors returned by [`LogindManager`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogindError {
    /// Identifier is empty, too long, or contains illegal characters.
    InvalidId,
    /// Bounded seat/session/inhibitor capacity reached.
    CapacityExceeded(&'static str),
    /// Seat does not exist.
    UnknownSeat,
    /// Session does not exist.
    UnknownSession,
    /// Inhibitor does not exist.
    UnknownInhibitor,
    /// Caller does not own the session or inhibitor (and lacks privilege).
    PermissionDenied,
    /// Illegal session state transition.
    InvalidTransition,
    /// Invalid inhibitor bitmask (empty or unknown bits).
    InvalidInhibitMask,
}

impl fmt::Display for LogindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId => f.write_str("invalid identifier"),
            Self::CapacityExceeded(w) => write!(f, "capacity exceeded: {w}"),
            Self::UnknownSeat => f.write_str("unknown seat"),
            Self::UnknownSession => f.write_str("unknown session"),
            Self::UnknownInhibitor => f.write_str("unknown inhibitor"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::InvalidTransition => f.write_str("invalid session state transition"),
            Self::InvalidInhibitMask => f.write_str("invalid inhibit mask"),
        }
    }
}

impl std::error::Error for LogindError {}

/// Session lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    /// Being initialized.
    Opening,
    /// Foreground active session on its seat.
    Active,
    /// Background logged-in session.
    Online,
    /// Terminating / closed (terminal).
    Closing,
}

impl SessionState {
    /// Return `true` when the session is permanently closing.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closing)
    }
}

/// Session lifecycle events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEvent {
    /// Bring session into foreground active state.
    Activate,
    /// Move active session to background online state.
    Deactivate,
    /// Begin closing session.
    Terminate,
}

/// Pure allocation-free session transition kernel.
#[must_use]
pub const fn next_session_state(from: SessionState, event: SessionEvent) -> Option<SessionState> {
    if from.is_terminal() {
        return None;
    }
    match (from, event) {
        (SessionState::Opening | SessionState::Online, SessionEvent::Activate) => {
            Some(SessionState::Active)
        }
        (SessionState::Opening | SessionState::Active, SessionEvent::Deactivate) => {
            Some(SessionState::Online)
        }
        (
            SessionState::Opening | SessionState::Active | SessionState::Online,
            SessionEvent::Terminate,
        ) => Some(SessionState::Closing),
        _ => None,
    }
}

/// Session presentation type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionKind {
    /// Text virtual console session.
    Tty,
    /// Wayland/graphical session.
    Graphical,
    /// Headless user manager session.
    User,
}

/// Inhibitor lock strength.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InhibitorMode {
    /// Hard block.
    Block,
    /// Cooperative delay before proceeding.
    Delay,
}

/// Tracked login session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    /// Unique session ID.
    pub id: u64,
    /// Owning user ID.
    pub uid: u32,
    /// Seat identifier (e.g. `"seat0"`).
    pub seat: String,
    /// Session kind.
    pub kind: SessionKind,
    /// Current state.
    pub state: SessionState,
    /// Whether the session screen/input is locked.
    pub locked: bool,
}

/// Tracked power/lifecycle inhibitor lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inhibitor {
    /// Unique inhibitor ID.
    pub id: u64,
    /// Owning user ID.
    pub uid: u32,
    /// Bitmask of [`INHIBIT_SHUTDOWN`]..[`INHIBIT_HANDLE_POWER_KEY`].
    pub what: u8,
    /// Block vs delay mode.
    pub mode: InhibitorMode,
}

/// Validate a seat identifier (`[a-z0-9_-]{1,32}`).
#[must_use]
pub fn is_valid_seat_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Pure seat, session, and inhibitor manager.
#[derive(Clone, Debug, Default)]
pub struct LogindManager {
    seats: BTreeSet<String>,
    active_on_seat: BTreeMap<String, u64>,
    sessions: BTreeMap<u64, Session>,
    inhibitors: BTreeMap<u64, Inhibitor>,
    next_session_id: u64,
    next_inhibitor_id: u64,
}

impl LogindManager {
    /// Create a new empty manager.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_session_id: 1,
            next_inhibitor_id: 1,
            ..Self::default()
        }
    }

    /// Register a seat enforcing [`MAX_SEATS`].
    pub fn add_seat(&mut self, seat: &str) -> Result<(), LogindError> {
        if !is_valid_seat_id(seat) {
            return Err(LogindError::InvalidId);
        }
        if !self.seats.contains(seat) && self.seats.len() >= MAX_SEATS {
            return Err(LogindError::CapacityExceeded("seats"));
        }
        self.seats.insert(seat.to_string());
        Ok(())
    }

    /// Open a new session on an existing seat enforcing [`MAX_SESSIONS`].
    pub fn open_session(
        &mut self,
        uid: u32,
        seat: &str,
        kind: SessionKind,
    ) -> Result<u64, LogindError> {
        if !self.seats.contains(seat) {
            return Err(LogindError::UnknownSeat);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(LogindError::CapacityExceeded("sessions"));
        }
        let id = self.next_session_id;
        self.next_session_id = self.next_session_id.saturating_add(1);
        self.sessions.insert(
            id,
            Session {
                id,
                uid,
                seat: seat.to_string(),
                kind,
                state: SessionState::Opening,
                locked: false,
            },
        );
        Ok(id)
    }

    /// Activate `session_id` on its seat, demoting any previously active session.
    pub fn activate_session(&mut self, session_id: u64) -> Result<(), LogindError> {
        let seat = self
            .sessions
            .get(&session_id)
            .ok_or(LogindError::UnknownSession)?
            .seat
            .clone();
        if self.sessions[&session_id].state.is_terminal() {
            return Err(LogindError::InvalidTransition);
        }
        if let Some(prev_id) = self.active_on_seat.insert(seat, session_id)
            && prev_id != session_id
            && let Some(prev) = self.sessions.get_mut(&prev_id)
            && let Some(next) = next_session_state(prev.state, SessionEvent::Deactivate)
        {
            prev.state = next;
        }
        let cur = self
            .sessions
            .get_mut(&session_id)
            .ok_or(LogindError::UnknownSession)?;
        if cur.state != SessionState::Active {
            cur.state = next_session_state(cur.state, SessionEvent::Activate)
                .ok_or(LogindError::InvalidTransition)?;
        }
        Ok(())
    }

    /// Set the lock flag on `session_id` (requires owner or `privileged`).
    pub fn set_locked(
        &mut self,
        session_id: u64,
        caller_uid: u32,
        privileged: bool,
        locked: bool,
    ) -> Result<(), LogindError> {
        let s = self
            .sessions
            .get_mut(&session_id)
            .ok_or(LogindError::UnknownSession)?;
        if !privileged && s.uid != caller_uid {
            return Err(LogindError::PermissionDenied);
        }
        if s.state.is_terminal() {
            return Err(LogindError::InvalidTransition);
        }
        s.locked = locked;
        Ok(())
    }

    /// Terminate `session_id` (requires owner or `privileged`).
    pub fn terminate_session(
        &mut self,
        session_id: u64,
        caller_uid: u32,
        privileged: bool,
    ) -> Result<(), LogindError> {
        let s = self
            .sessions
            .get_mut(&session_id)
            .ok_or(LogindError::UnknownSession)?;
        if !privileged && s.uid != caller_uid {
            return Err(LogindError::PermissionDenied);
        }
        let next = next_session_state(s.state, SessionEvent::Terminate)
            .ok_or(LogindError::InvalidTransition)?;
        s.state = next;
        let seat = s.seat.clone();
        if self.active_on_seat.get(&seat) == Some(&session_id) {
            self.active_on_seat.remove(&seat);
        }
        Ok(())
    }

    /// Acquire an inhibitor lock enforcing [`MAX_INHIBITORS`].
    pub fn acquire_inhibitor(
        &mut self,
        uid: u32,
        what: u8,
        mode: InhibitorMode,
    ) -> Result<u64, LogindError> {
        if what == 0 || (what & !INHIBIT_ALL) != 0 {
            return Err(LogindError::InvalidInhibitMask);
        }
        if self.inhibitors.len() >= MAX_INHIBITORS {
            return Err(LogindError::CapacityExceeded("inhibitors"));
        }
        let id = self.next_inhibitor_id;
        self.next_inhibitor_id = self.next_inhibitor_id.saturating_add(1);
        self.inhibitors.insert(
            id,
            Inhibitor {
                id,
                uid,
                what,
                mode,
            },
        );
        Ok(id)
    }

    /// Release an inhibitor lock (requires owner or `privileged`).
    pub fn release_inhibitor(
        &mut self,
        id: u64,
        caller_uid: u32,
        privileged: bool,
    ) -> Result<(), LogindError> {
        let inh = self
            .inhibitors
            .get(&id)
            .ok_or(LogindError::UnknownInhibitor)?;
        if !privileged && inh.uid != caller_uid {
            return Err(LogindError::PermissionDenied);
        }
        self.inhibitors.remove(&id);
        Ok(())
    }

    /// Return `true` if any active `Block` inhibitor covers `what`.
    #[must_use]
    pub fn is_blocked(&self, what: u8) -> bool {
        self.inhibitors
            .values()
            .any(|i| i.mode == InhibitorMode::Block && (i.what & what) != 0)
    }

    /// Transition `session_id` from `Opening` or `Active` to `Online`.
    pub fn deactivate_session(&mut self, session_id: u64) -> Result<(), LogindError> {
        let s = self
            .sessions
            .get_mut(&session_id)
            .ok_or(LogindError::UnknownSession)?;
        let next = next_session_state(s.state, SessionEvent::Deactivate)
            .ok_or(LogindError::InvalidTransition)?;
        s.state = next;
        let seat = s.seat.clone();
        if self.active_on_seat.get(&seat) == Some(&session_id) {
            self.active_on_seat.remove(&seat);
        }
        Ok(())
    }

    /// Inspect a session by ID.
    #[must_use]
    pub fn session(&self, id: u64) -> Option<&Session> {
        self.sessions.get(&id)
    }

    /// Iterate over all tracked sessions in ascending ID order.
    pub fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.values()
    }

    /// Iterate over all registered seat identifiers in lexicographical order.
    pub fn seats(&self) -> impl Iterator<Item = &str> {
        self.seats.iter().map(String::as_str)
    }

    /// Iterate over all active inhibitor locks in ascending ID order.
    pub fn inhibitors(&self) -> impl Iterator<Item = &Inhibitor> {
        self.inhibitors.values()
    }

    /// Return `true` when `uid` still owns at least one non-terminal session.
    #[must_use]
    pub fn has_live_session_for_uid(&self, uid: u32) -> bool {
        self.sessions
            .values()
            .any(|s| s.uid == uid && !s.state.is_terminal())
    }

    /// Return sorted unique UIDs that currently own at least one non-terminal session.
    #[must_use]
    pub fn active_users(&self) -> Vec<u32> {
        let mut users = BTreeSet::new();
        for s in self.sessions.values() {
            if !s.state.is_terminal() {
                users.insert(s.uid);
            }
        }
        users.into_iter().collect()
    }
}
