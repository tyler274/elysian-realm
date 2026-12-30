//! Lock-free single-word epoch-tagged L1 provisioning lifecycle latch
//! (`DAB-1489`, `M30.3`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle phase of an L1 `l1agents/elysian` provisioning run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProvisionPhase {
    /// Initial idle state before target validation.
    Idle = 0,
    /// Target and pool configuration passed all fail-closed checks.
    Validated = 1,
    /// Pool and dataset creation actively running (single winner).
    Provisioning = 2,
    /// Pool and all 7 encrypted child datasets are provisioned and ready.
    Ready = 3,
    /// Absorbing aborted state preventing further provisioning steps.
    Aborted = 4,
}

impl ProvisionPhase {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Validated,
            2 => Self::Provisioning,
            3 => Self::Ready,
            4 => Self::Aborted,
            _ => Self::Idle,
        }
    }
}

/// Error returned on invalid or stale latch transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatchError {
    /// Transition disallowed in current phase.
    InvalidTransition,
    /// Stale or out-of-range epoch token.
    EpochMismatch,
    /// Epoch counter exhausted `MAX_EPOCH`.
    EpochExhausted,
}

/// Bitmask covering the 3-bit [`ProvisionPhase`] field.
pub const STATE_MASK: u64 = 0x7;
/// Bit shift locating the 61-bit monotonic epoch field.
pub const EPOCH_SHIFT: u32 = 3;
/// Maximum representable 61-bit epoch value.
pub const MAX_EPOCH: u64 = (1u64 << 61) - 1;

/// Packs `(phase, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_phase_word(phase: ProvisionPhase, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | (phase as u64)
}

/// Unpacks a single atomic word into `(phase, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_phase_word(word: u64) -> (ProvisionPhase, u64) {
    (
        ProvisionPhase::from_bits((word & STATE_MASK) as u8),
        word >> EPOCH_SHIFT,
    )
}

/// Single-word atomic latch enforcing single-winner provisioning and absorbing aborts.
pub struct AtomicProvisionLatch {
    word: AtomicU64,
}

impl Default for AtomicProvisionLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicProvisionLatch {
    /// Creates an idle latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an idle latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(ProvisionPhase, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (ProvisionPhase, u64) {
        unpack_phase_word(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Idle -> Validated` and returns the new epoch token.
    pub fn mark_validated(&self) -> Result<u64, LatchError> {
        self.cas_from_state(ProvisionPhase::Idle, ProvisionPhase::Validated)
    }

    /// Transitions `Validated -> Provisioning` only if `expected_epoch` matches.
    pub fn begin_provisioning(&self, expected_epoch: u64) -> Result<u64, LatchError> {
        self.cas_with_epoch(
            ProvisionPhase::Validated,
            ProvisionPhase::Provisioning,
            expected_epoch,
        )
    }

    /// Transitions `Provisioning -> Ready` only if `expected_epoch` matches.
    pub fn mark_ready(&self, expected_epoch: u64) -> Result<u64, LatchError> {
        self.cas_with_epoch(
            ProvisionPhase::Provisioning,
            ProvisionPhase::Ready,
            expected_epoch,
        )
    }

    /// Atomically transitions any non-`Aborted` state into absorbing `Aborted`.
    pub fn abort(&self) -> Result<u64, LatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_phase_word(cur);
            if st == ProvisionPhase::Aborted {
                return Err(LatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(LatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_phase_word(ProvisionPhase::Aborted, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    fn cas_from_state(
        &self,
        expected: ProvisionPhase,
        target: ProvisionPhase,
    ) -> Result<u64, LatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_phase_word(cur);
            if st != expected {
                return Err(LatchError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(LatchError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_phase_word(target, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    fn cas_with_epoch(
        &self,
        expected: ProvisionPhase,
        target: ProvisionPhase,
        expected_epoch: u64,
    ) -> Result<u64, LatchError> {
        if expected_epoch >= MAX_EPOCH {
            return Err(LatchError::EpochMismatch);
        }
        let cur = pack_phase_word(expected, expected_epoch);
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack_phase_word(target, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(obs) => {
                let (_, ep) = unpack_phase_word(obs);
                if ep != expected_epoch {
                    Err(LatchError::EpochMismatch)
                } else {
                    Err(LatchError::InvalidTransition)
                }
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn provision_latch_happy_path_and_absorbing_abort() {
        let latch = AtomicProvisionLatch::new();
        assert_eq!(latch.snapshot(), (ProvisionPhase::Idle, 0));
        let e1 = latch.mark_validated().unwrap();
        let e2 = latch.begin_provisioning(e1).unwrap();
        assert_eq!(latch.begin_provisioning(e1), Err(LatchError::EpochMismatch));
        let e3 = latch.mark_ready(e2).unwrap();
        assert_eq!(latch.snapshot(), (ProvisionPhase::Ready, e3));
        let e4 = latch.abort().unwrap();
        assert_eq!(latch.snapshot(), (ProvisionPhase::Aborted, e4));
        assert_eq!(latch.abort(), Err(LatchError::InvalidTransition));
        assert_eq!(latch.mark_validated(), Err(LatchError::InvalidTransition));
    }
}
