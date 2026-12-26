//! Lock-free single-word epoch-tagged GPU VFIO safe-restore-trap latch
//! (`DAB-1480`, `M28.6`).
//!
//! Packs [`RestoreLatchState`] (`bits 0..=2`) and a monotonic 61-bit generation
//! `epoch` (`bits 3..=63`) in one `AtomicU64` so concurrent observers never see
//! a torn `(state, epoch)` pair and host GPU restoration cannot be silently lost.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle state of the GPU VFIO safe-restore trap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RestoreLatchState {
    /// Device is bound to host driver; no passthrough active.
    Idle = 0,
    /// Safe restore trap is armed and ready to bind `vfio-pci`.
    Armed = 1,
    /// Device is actively assigned to a guest VM under `vfio-pci`.
    Active = 2,
    /// Safe restore trap is executing rebind back to the host driver.
    Restoring = 3,
    /// Absorbing fault state requiring explicit operator recovery with epoch bump.
    Faulted = 4,
}

impl RestoreLatchState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Armed,
            2 => Self::Active,
            3 => Self::Restoring,
            4 => Self::Faulted,
            _ => Self::Idle,
        }
    }
}

/// Error returned on invalid or stale latch transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoverLatchError {
    /// Transition is disallowed in the current state.
    InvalidTransition,
    /// Caller supplied a stale or out-of-range epoch token.
    EpochMismatch,
    /// Epoch counter reached `MAX_EPOCH` without reset.
    EpochExhausted,
}

/// Bitmask covering the 3-bit [`RestoreLatchState`] field.
pub const STATE_MASK: u64 = 0x7;
/// Bit shift locating the 61-bit monotonic epoch field.
pub const EPOCH_SHIFT: u32 = 3;
/// Maximum representable 61-bit epoch value.
pub const MAX_EPOCH: u64 = (1u64 << 61) - 1;

/// Packs `(state, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_restore_word(state: RestoreLatchState, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | (state as u64)
}

/// Unpacks a single atomic word into `(state, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_restore_word(word: u64) -> (RestoreLatchState, u64) {
    (
        RestoreLatchState::from_bits((word & STATE_MASK) as u8),
        word >> EPOCH_SHIFT,
    )
}

/// Single-word atomic restore-trap latch guaranteeing single-winner arming and
/// non-losing host restore transitions.
pub struct AtomicCutoverLatch {
    word: AtomicU64,
}

impl Default for AtomicCutoverLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicCutoverLatch {
    /// Creates an idle restore-trap latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an idle restore-trap latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(RestoreLatchState, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (RestoreLatchState, u64) {
        unpack_restore_word(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Idle -> Armed` and returns the new epoch token.
    pub fn arm_restore_trap(&self) -> Result<u64, CutoverLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_restore_word(cur);
            if st != RestoreLatchState::Idle {
                return Err(CutoverLatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(CutoverLatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_restore_word(RestoreLatchState::Armed, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `Armed -> Active` only if `expected_epoch` matches.
    pub fn enter_vfio(&self, expected_epoch: u64) -> Result<(), CutoverLatchError> {
        if expected_epoch > MAX_EPOCH {
            return Err(CutoverLatchError::EpochMismatch);
        }
        let cur = pack_restore_word(RestoreLatchState::Armed, expected_epoch);
        match self.word.compare_exchange(
            cur,
            pack_restore_word(RestoreLatchState::Active, expected_epoch),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (_, ep) = unpack_restore_word(obs);
                if ep != expected_epoch {
                    Err(CutoverLatchError::EpochMismatch)
                } else {
                    Err(CutoverLatchError::InvalidTransition)
                }
            }
        }
    }

    /// Atomically triggers host restore (`Armed | Active -> Restoring`) with an epoch bump.
    pub fn trigger_restore(&self) -> Result<u64, CutoverLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_restore_word(cur);
            if !matches!(st, RestoreLatchState::Armed | RestoreLatchState::Active) {
                return Err(CutoverLatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(CutoverLatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_restore_word(RestoreLatchState::Restoring, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Completes host restoration (`Restoring -> Idle`) only if `expected_epoch` matches.
    pub fn complete_restore(&self, expected_epoch: u64) -> Result<u64, CutoverLatchError> {
        if expected_epoch >= MAX_EPOCH {
            return Err(CutoverLatchError::EpochMismatch);
        }
        let cur = pack_restore_word(RestoreLatchState::Restoring, expected_epoch);
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack_restore_word(RestoreLatchState::Idle, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(obs) => {
                let (_, ep) = unpack_restore_word(obs);
                if ep != expected_epoch {
                    Err(CutoverLatchError::EpochMismatch)
                } else {
                    Err(CutoverLatchError::InvalidTransition)
                }
            }
        }
    }

    /// Latches `Faulted` from any non-`Faulted` state and bumps epoch.
    pub fn trip_fault(&self) -> Result<u64, CutoverLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_restore_word(cur);
            if st == RestoreLatchState::Faulted {
                return Err(CutoverLatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(CutoverLatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_restore_word(RestoreLatchState::Faulted, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn restore_trap_lifecycle_and_epoch_fencing() {
        let latch = AtomicCutoverLatch::new();
        assert_eq!(latch.snapshot(), (RestoreLatchState::Idle, 0));

        let arm_ep = latch.arm_restore_trap().unwrap();
        assert_eq!(arm_ep, 1);
        assert_eq!(
            latch.arm_restore_trap(),
            Err(CutoverLatchError::InvalidTransition)
        );
        latch.enter_vfio(arm_ep).unwrap();
        assert_eq!(
            latch.enter_vfio(arm_ep),
            Err(CutoverLatchError::InvalidTransition)
        );

        let restore_ep = latch.trigger_restore().unwrap();
        assert_eq!(restore_ep, 2);
        assert_eq!(
            latch.complete_restore(arm_ep),
            Err(CutoverLatchError::EpochMismatch)
        );
        let idle_ep = latch.complete_restore(restore_ep).unwrap();
        assert_eq!(idle_ep, 3);
        assert_eq!(latch.snapshot(), (RestoreLatchState::Idle, 3));

        let fault_ep = latch.trip_fault().unwrap();
        assert_eq!(fault_ep, 4);
        assert_eq!(
            latch.trip_fault(),
            Err(CutoverLatchError::InvalidTransition)
        );
        assert_eq!(
            latch.arm_restore_trap(),
            Err(CutoverLatchError::InvalidTransition)
        );
    }
}
