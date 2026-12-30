//! Lock-free single-word epoch-tagged L1 dogfood session FSM (`loom`-aware).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::DogfoodError;

/// Bit shift separating the 3-bit [`DogfoodPhase`] tag from the 61-bit epoch.
pub const PHASE_SHIFT: u32 = 61;
/// Mask extracting the 61-bit monotonic epoch counter (`(1 << 61) - 1`).
pub const MAX_SESSION_EPOCH: u64 = 0x1fff_ffff_ffff_ffffu64;

/// Lifecycle phase of one L1 sub-host dogfood session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DogfoodPhase {
    /// Initial unprovisioned session.
    Idle = 0,
    /// L1 VM dataset cloned and isolated under `/agents/elysian/vms`.
    Provisioned = 1,
    /// Environment policy verified and ready for interactive/headless run.
    Ready = 2,
    /// Toolchain / IDE / ACP / swarm probes actively executing.
    Running = 3,
    /// Core probes finished with zero failures.
    Verified = 4,
    /// Absorbing failure state.
    Failed = 5,
    /// Absorbing torn-down state.
    TornDown = 6,
}

impl DogfoodPhase {
    /// Decodes a raw 3-bit tag into a [`DogfoodPhase`].
    #[must_use]
    pub const fn from_raw(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Idle),
            1 => Some(Self::Provisioned),
            2 => Some(Self::Ready),
            3 => Some(Self::Running),
            4 => Some(Self::Verified),
            5 => Some(Self::Failed),
            6 => Some(Self::TornDown),
            _ => None,
        }
    }

    /// Returns `true` when `self` is an absorbing terminal phase.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Failed | Self::TornDown)
    }
}

/// Pure transition predicate for `(from -> to)`.
#[must_use]
pub const fn can_transition_phase(from: DogfoodPhase, to: DogfoodPhase) -> bool {
    if from.is_terminal() {
        return false;
    }
    matches!(
        (from, to),
        (DogfoodPhase::Idle, DogfoodPhase::Provisioned)
            | (DogfoodPhase::Provisioned, DogfoodPhase::Ready)
            | (DogfoodPhase::Ready, DogfoodPhase::Running)
            | (DogfoodPhase::Running, DogfoodPhase::Verified)
            | (_, DogfoodPhase::Failed | DogfoodPhase::TornDown)
    )
}

/// Packs `(phase, epoch)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_session_word(phase: DogfoodPhase, epoch: u64) -> u64 {
    ((phase as u64) << PHASE_SHIFT) | (epoch & MAX_SESSION_EPOCH)
}

/// Unpacks a 64-bit atomic word into `(phase, epoch)`.
#[must_use]
pub const fn unpack_session_word(word: u64) -> (Option<DogfoodPhase>, u64) {
    let tag = (word >> PHASE_SHIFT) as u8;
    let epoch = word & MAX_SESSION_EPOCH;
    (DogfoodPhase::from_raw(tag), epoch)
}

/// Lock-free single-word epoch-tagged dogfood session state machine.
pub struct AtomicDogfoodSession {
    state: AtomicU64,
}

impl AtomicDogfoodSession {
    /// Creates a new session in [`DogfoodPhase::Idle`] at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(pack_session_word(DogfoodPhase::Idle, 0)),
        }
    }

    /// Reads the current `(phase, epoch)` with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> (DogfoodPhase, u64) {
        let word = self.state.load(Ordering::Acquire);
        let (phase, epoch) = unpack_session_word(word);
        (phase.unwrap_or(DogfoodPhase::Failed), epoch)
    }

    /// Attempts a single-CAS transition from `expected` to `next`, incrementing
    /// the monotonic epoch on success. Rejects terminal exits, invalid edges,
    /// and epoch exhaustion.
    pub fn transition(
        &self,
        expected: DogfoodPhase,
        next: DogfoodPhase,
    ) -> Result<u64, DogfoodError> {
        if !can_transition_phase(expected, next) {
            return Err(DogfoodError::InvalidTransition);
        }
        let cur = self.state.load(Ordering::Acquire);
        let (cur_phase, cur_epoch) = unpack_session_word(cur);
        if cur_phase != Some(expected) || cur_epoch >= MAX_SESSION_EPOCH {
            return Err(DogfoodError::InvalidTransition);
        }
        let new_epoch = cur_epoch + 1;
        let target = pack_session_word(next, new_epoch);
        self.state
            .compare_exchange(cur, target, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| new_epoch)
            .map_err(|_| DogfoodError::InvalidTransition)
    }

    /// Forces transition into absorbing [`DogfoodPhase::TornDown`] unless
    /// already terminal.
    pub fn teardown(&self) -> Result<u64, DogfoodError> {
        let cur = self.state.load(Ordering::Acquire);
        let (cur_phase, cur_epoch) = unpack_session_word(cur);
        let Some(p) = cur_phase else {
            return Err(DogfoodError::InvalidTransition);
        };
        if p.is_terminal() || cur_epoch >= MAX_SESSION_EPOCH {
            return Err(DogfoodError::InvalidTransition);
        }
        let new_epoch = cur_epoch + 1;
        let target = pack_session_word(DogfoodPhase::TornDown, new_epoch);
        self.state
            .compare_exchange(cur, target, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| new_epoch)
            .map_err(|_| DogfoodError::InvalidTransition)
    }
}

impl Default for AtomicDogfoodSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_transitions_and_absorbing_states() {
        let s = AtomicDogfoodSession::new();
        assert_eq!(s.snapshot(), (DogfoodPhase::Idle, 0));
        assert_eq!(
            s.transition(DogfoodPhase::Idle, DogfoodPhase::Running),
            Err(DogfoodError::InvalidTransition)
        );
        assert_eq!(
            s.transition(DogfoodPhase::Idle, DogfoodPhase::Provisioned),
            Ok(1)
        );
        assert_eq!(
            s.transition(DogfoodPhase::Provisioned, DogfoodPhase::Ready),
            Ok(2)
        );
        assert_eq!(
            s.transition(DogfoodPhase::Ready, DogfoodPhase::Running),
            Ok(3)
        );
        assert_eq!(
            s.transition(DogfoodPhase::Running, DogfoodPhase::Verified),
            Ok(4)
        );
        assert_eq!(s.teardown(), Ok(5));
        assert_eq!(
            s.transition(DogfoodPhase::TornDown, DogfoodPhase::Idle),
            Err(DogfoodError::InvalidTransition)
        );
    }
}
