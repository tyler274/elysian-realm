//! Lock-free monotonic 64-bit release-gate state latch (absorbing `Failed`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Monotonic lifecycle phase of a release-gate evaluation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GatePhase {
    /// Gate has not started checking.
    Init = 0,
    /// Checks are actively executing.
    Checking = 1,
    /// All checks passed and release publication is authorized.
    Passed = 2,
    /// Release publication has been committed (single-shot).
    Published = 3,
}

impl GatePhase {
    const fn from_bits(bits: u64) -> Self {
        match bits & 0x3 {
            0 => Self::Init,
            1 => Self::Checking,
            2 => Self::Passed,
            _ => Self::Published,
        }
    }
}

/// Bit 2 marks an absorbing failure latch (`Failed` permanently blocks publication).
const FAILED_BIT: u64 = 1 << 2;
/// Bits 3..64 hold the monotonic generation counter.
const EPOCH_SHIFT: u32 = 3;
const MAX_EPOCH: u64 = u64::MAX >> EPOCH_SHIFT;

/// Errors returned when a release-gate state transition is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    /// Gate is permanently latched in the `Failed` state.
    FailedLatched,
    /// Requested transition would regress or skip the required phase order.
    InvalidTransition,
    /// Epoch counter reached saturation.
    EpochExhausted,
}

/// Point-in-time snapshot of [`AtomicReleaseGateLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateSnapshot {
    /// Current lifecycle phase.
    pub phase: GatePhase,
    /// Whether failure has been permanently latched.
    pub failed: bool,
    /// Monotonic transition counter.
    pub epoch: u64,
}

/// Single-word atomic release-gate state latch enforcing monotonic phase progression
/// and an absorbing `Failed` bit that dominates `Passed`/`Published`.
pub struct AtomicReleaseGateLatch {
    word: AtomicU64,
}

impl Default for AtomicReleaseGateLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicReleaseGateLatch {
    /// Constructs a latch in [`GatePhase::Init`] with `failed = false`, `epoch = 0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads the current snapshot with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> GateSnapshot {
        let raw = self.word.load(Ordering::Acquire);
        GateSnapshot {
            phase: GatePhase::from_bits(raw),
            failed: (raw & FAILED_BIT) != 0,
            epoch: raw >> EPOCH_SHIFT,
        }
    }

    /// Transitions strictly from `expected_from` to `next` (unless failed or already advanced).
    pub fn advance(&self, expected_from: GatePhase, next: GatePhase) -> Result<u64, GateError> {
        if (next as u8) != (expected_from as u8) + 1 {
            return Err(GateError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & FAILED_BIT) != 0 {
                return Err(GateError::FailedLatched);
            }
            if GatePhase::from_bits(cur) != expected_from {
                return Err(GateError::InvalidTransition);
            }
            let epoch = cur >> EPOCH_SHIFT;
            if epoch >= MAX_EPOCH {
                return Err(GateError::EpochExhausted);
            }
            let new_epoch = epoch + 1;
            let new_word = (new_epoch << EPOCH_SHIFT) | (next as u64);
            match self.word.compare_exchange_weak(
                cur,
                new_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(new_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches failure unless already [`GatePhase::Published`].
    pub fn latch_fail(&self) -> Result<u64, GateError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if GatePhase::from_bits(cur) == GatePhase::Published {
                return Err(GateError::InvalidTransition);
            }
            let epoch = cur >> EPOCH_SHIFT;
            if (cur & FAILED_BIT) != 0 {
                return Ok(epoch);
            }
            if epoch >= MAX_EPOCH {
                return Err(GateError::EpochExhausted);
            }
            let new_epoch = epoch + 1;
            let new_word = (new_epoch << EPOCH_SHIFT) | FAILED_BIT | (cur & 0x3);
            match self.word.compare_exchange_weak(
                cur,
                new_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(new_epoch),
                Err(obs) => cur = obs,
            }
        }
    }
}
