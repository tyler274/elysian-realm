//! Single-word lock-free CoW ZFS delegation session state machine
//! (`DAB-1488`).
//!
//! Packs `phase` (bits `60..=63`), 28-bit monotonic `epoch` (bits `32..=59`),
//! and `active_sessions` (bits `0..=31`) in one `AtomicU64`.
//! [`SessionPhase::Revoked`] is strictly absorbing.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::policy::DelegateError;

/// Maximum concurrent CoW clone sessions permitted per host delegation gate.
pub const MAX_CONCURRENT_SESSIONS: u32 = 32;

/// Maximum 28-bit monotonic session epoch before wraparound rejection.
pub const MAX_SESSION_EPOCH: u32 = (1u32 << 28) - 1;

/// Maximum byte length of a delegated CoW clone session name.
pub const MAX_SESSION_NAME_LEN: usize = 48;

const PHASE_SHIFT: u32 = 60;
const EPOCH_SHIFT: u32 = 32;
const EPOCH_MASK: u64 = MAX_SESSION_EPOCH as u64;
const COUNT_MASK: u64 = 0xFFFF_FFFF;

/// Lifecycle phase of a host-to-VM ZFS delegation session gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionPhase {
    /// No active CoW session clone.
    Idle = 0,
    /// One or more CoW session clones created.
    Cloned = 1,
    /// Cloned dataset actively mounted in a VM.
    Mounted = 2,
    /// Rollback and teardown in progress.
    RollingBack = 3,
    /// Absorbing revoked state (no further clones or mounts permitted).
    Revoked = 4,
}

impl SessionPhase {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0xF {
            1 => Self::Cloned,
            2 => Self::Mounted,
            3 => Self::RollingBack,
            4 => Self::Revoked,
            _ => Self::Idle,
        }
    }
}

#[inline]
const fn pack(phase: SessionPhase, epoch: u32, active: u32) -> u64 {
    ((phase as u64) << PHASE_SHIFT)
        | (((epoch as u64) & EPOCH_MASK) << EPOCH_SHIFT)
        | (active as u64)
}

#[inline]
const fn unpack(word: u64) -> (SessionPhase, u32, u32) {
    (
        SessionPhase::from_bits((word >> PHASE_SHIFT) as u8),
        ((word >> EPOCH_SHIFT) & EPOCH_MASK) as u32,
        (word & COUNT_MASK) as u32,
    )
}

#[cfg(kani)]
pub(crate) const fn pack_for_kani(
    phase: SessionPhase,
    epoch: u32,
    active: u32,
) -> (SessionPhase, u32, u32) {
    unpack(pack(phase, epoch, active))
}

/// Validates a delegated CoW session identifier (`1..=48` ASCII `[a-z0-9_-]`,
/// starting with `[a-z0-9]`, blocking reserved `.zfs` / key tokens).
pub fn validate_session_name(name: &str) -> Result<(), DelegateError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SESSION_NAME_LEN {
        return Err(DelegateError::InvalidSessionName);
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(DelegateError::InvalidSessionName);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(DelegateError::InvalidSessionName);
    }
    if name == "keylocation" || name == "raw-key" || name == "wrap-key" {
        return Err(DelegateError::DeniedKeyExposure);
    }
    Ok(())
}

/// Lock-free atomic gate governing CoW clone creation, mounting, rollback, and
/// permanent revocation.
pub struct AtomicSessionGate {
    word: AtomicU64,
}

impl Default for AtomicSessionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSessionGate {
    /// Creates an idle gate at epoch `0` with `0` active sessions.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an idle gate under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads a coherent `(phase, epoch, active_sessions)` snapshot with `Acquire`.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (SessionPhase, u32, u32) {
        unpack(self.word.load(Ordering::Acquire))
    }

    /// Reserves one CoW clone session (`Idle | Cloned -> Cloned`), returning
    /// `(new_epoch, active_sessions)`.
    pub fn create_clone(&self, max_sessions: u32) -> Result<(u32, u32), DelegateError> {
        let cap = max_sessions.clamp(1, MAX_CONCURRENT_SESSIONS);
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, active) = unpack(cur);
            if !matches!(phase, SessionPhase::Idle | SessionPhase::Cloned) {
                return Err(DelegateError::InvalidTransition);
            }
            if active >= cap {
                return Err(DelegateError::TooManySessions);
            }
            if ep >= MAX_SESSION_EPOCH {
                return Err(DelegateError::EpochExhausted);
            }
            let next_ep = ep + 1;
            let next_active = active + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(SessionPhase::Cloned, next_ep, next_active),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok((next_ep, next_active)),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `Cloned -> Mounted` if `expected_epoch` matches.
    pub fn mount_session(&self, expected_epoch: u32) -> Result<(), DelegateError> {
        if expected_epoch > MAX_SESSION_EPOCH {
            return Err(DelegateError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, active) = unpack(cur);
            if phase != SessionPhase::Cloned || ep != expected_epoch {
                return Err(DelegateError::InvalidTransition);
            }
            match self.word.compare_exchange_weak(
                cur,
                pack(SessionPhase::Mounted, ep, active),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `Cloned | Mounted -> RollingBack` if `expected_epoch` matches.
    pub fn begin_rollback(&self, expected_epoch: u32) -> Result<(), DelegateError> {
        if expected_epoch > MAX_SESSION_EPOCH {
            return Err(DelegateError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, active) = unpack(cur);
            if !matches!(phase, SessionPhase::Cloned | SessionPhase::Mounted)
                || ep != expected_epoch
            {
                return Err(DelegateError::InvalidTransition);
            }
            match self.word.compare_exchange_weak(
                cur,
                pack(SessionPhase::RollingBack, ep, active),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Completes CoW rollback (`RollingBack -> Idle`), clearing `active` and bumping `epoch`.
    pub fn finish_rollback(&self, expected_epoch: u32) -> Result<u32, DelegateError> {
        if expected_epoch > MAX_SESSION_EPOCH {
            return Err(DelegateError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, _) = unpack(cur);
            if phase != SessionPhase::RollingBack || ep != expected_epoch {
                return Err(DelegateError::InvalidTransition);
            }
            if ep >= MAX_SESSION_EPOCH {
                return Err(DelegateError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(SessionPhase::Idle, next_ep, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently transitions any state into absorbing [`SessionPhase::Revoked`].
    pub fn revoke(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, active) = unpack(cur);
            if phase == SessionPhase::Revoked {
                return;
            }
            match self.word.compare_exchange_weak(
                cur,
                pack(SessionPhase::Revoked, ep, active),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn session_name_lifecycle_and_absorbing_revoke() {
        assert_eq!(validate_session_name("vm-l1_01"), Ok(()));
        assert_eq!(
            validate_session_name("-bad"),
            Err(DelegateError::InvalidSessionName)
        );
        assert_eq!(
            validate_session_name("BadCase"),
            Err(DelegateError::InvalidSessionName)
        );
        assert_eq!(
            validate_session_name("keylocation"),
            Err(DelegateError::DeniedKeyExposure)
        );

        let gate = AtomicSessionGate::new();
        assert_eq!(gate.snapshot(), (SessionPhase::Idle, 0, 0));
        let (ep1, cnt1) = gate.create_clone(2).unwrap();
        assert_eq!((ep1, cnt1), (1, 1));
        let (ep2, cnt2) = gate.create_clone(2).unwrap();
        assert_eq!((ep2, cnt2), (2, 2));
        assert_eq!(gate.create_clone(2), Err(DelegateError::TooManySessions));
        assert_eq!(gate.mount_session(ep2), Ok(()));
        assert_eq!(gate.begin_rollback(ep2), Ok(()));
        let ep3 = gate.finish_rollback(ep2).unwrap();
        assert_eq!(ep3, 3);
        assert_eq!(gate.snapshot(), (SessionPhase::Idle, 3, 0));

        let (ep4, _) = gate.create_clone(2).unwrap();
        gate.revoke();
        assert_eq!(gate.snapshot().0, SessionPhase::Revoked);
        assert_eq!(
            gate.mount_session(ep4),
            Err(DelegateError::InvalidTransition)
        );
        assert_eq!(gate.create_clone(2), Err(DelegateError::InvalidTransition));
    }
}
