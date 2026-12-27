//! Single-word lock-free epoch-tagged lifecycle and budget controller for
//! `elysian-vmm-faultblk` (`M46.1`, `DAB-1943`).
//!
//! Packs `phase` (bits `60..=63`), monotonic 28-bit `epoch` (bits `32..=59`),
//! and `injected` fault count (bits `0..=31`) into one `AtomicU64`.
//! [`FaultBlkPhase::Aborted`] is strictly absorbing.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_fault_lab::{FaultLabError, MAX_FAULT_BUDGET};

/// Maximum 28-bit epoch value before wraparound rejection.
pub const MAX_FAULTBLK_EPOCH: u32 = (1u32 << 28) - 1;

const PHASE_SHIFT: u32 = 60;
const EPOCH_SHIFT: u32 = 32;
const EPOCH_MASK: u64 = MAX_FAULTBLK_EPOCH as u64;
const COUNT_MASK: u64 = 0xFFFF_FFFF;

/// Lifecycle phase of a fault-injecting virtual block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FaultBlkPhase {
    /// Device is accepting reads, writes, flushes, and fault injections.
    Active = 0,
    /// Power-cut occurred; working image has rolled back to durable snapshot.
    Cut = 1,
    /// Absorbing safety-abort state; no further I/O or injections allowed.
    Aborted = 2,
}

impl FaultBlkPhase {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0xF {
            0 => Self::Active,
            1 => Self::Cut,
            // Reserved values fail closed to the absorbing Aborted state.
            _ => Self::Aborted,
        }
    }
}

#[inline]
pub(crate) const fn pack_word(phase: FaultBlkPhase, epoch: u32, injected: u32) -> u64 {
    ((phase as u64) << PHASE_SHIFT)
        | (((epoch as u64) & EPOCH_MASK) << EPOCH_SHIFT)
        | (injected as u64)
}

#[inline]
pub(crate) const fn unpack_word(word: u64) -> (FaultBlkPhase, u32, u32) {
    (
        FaultBlkPhase::from_bits((word >> PHASE_SHIFT) as u8),
        ((word >> EPOCH_SHIFT) & EPOCH_MASK) as u32,
        (word & COUNT_MASK) as u32,
    )
}

/// Lock-free atomic state machine governing fault-injection budget,
/// power-cut transitions, and absorbing abort semantics.
pub struct AtomicFaultBlkState {
    word: AtomicU64,
    budget: u32,
}

impl AtomicFaultBlkState {
    /// Creates an active controller at epoch `0` with `budget` clamped to
    /// `1..=MAX_FAULT_BUDGET`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(budget: u32) -> Self {
        let clamped = clamp_budget(budget);
        Self {
            word: AtomicU64::new(0),
            budget: clamped,
        }
    }

    /// Creates an active controller under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(budget: u32) -> Self {
        let clamped = clamp_budget(budget);
        Self {
            word: AtomicU64::new(0),
            budget: clamped,
        }
    }

    /// Returns the configured maximum fault injection budget.
    #[must_use]
    pub const fn budget(&self) -> u32 {
        self.budget
    }

    /// Returns the current `(phase, epoch, injected_count)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (FaultBlkPhase, u32, u32) {
        unpack_word(self.word.load(Ordering::Acquire))
    }

    /// Atomically consumes one fault slot if `phase == Active`,
    /// `epoch == expected_epoch`, and `injected < budget`.
    ///
    /// Returns the updated `(epoch, injected)` pair on success.
    pub fn try_consume_fault(&self, expected_epoch: u32) -> Result<(u32, u32), FaultLabError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, epoch, count) = unpack_word(cur);
            if phase != FaultBlkPhase::Active || epoch != expected_epoch {
                return Err(FaultLabError::InvalidTransition);
            }
            if count >= self.budget {
                return Err(FaultLabError::BudgetExhausted);
            }
            let next_count = count + 1;
            let next = pack_word(FaultBlkPhase::Active, epoch, next_count);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok((epoch, next_count)),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Transitions an `Active` device to `Cut` (simulated power-cut).
    ///
    /// Fails if already `Cut` or `Aborted`.
    pub fn trigger_power_cut(&self, expected_epoch: u32) -> Result<(), FaultLabError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, epoch, count) = unpack_word(cur);
            if phase != FaultBlkPhase::Active || epoch != expected_epoch {
                return Err(FaultLabError::InvalidTransition);
            }
            let next = pack_word(FaultBlkPhase::Cut, epoch, count);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Reboots from `Cut` back to `Active` with `epoch + 1`, preserving total
    /// `injected` count against the campaign budget.
    pub fn resume_after_cut(&self) -> Result<u32, FaultLabError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, epoch, count) = unpack_word(cur);
            if phase != FaultBlkPhase::Cut {
                return Err(FaultLabError::InvalidTransition);
            }
            if epoch >= MAX_FAULTBLK_EPOCH {
                return Err(FaultLabError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_word(FaultBlkPhase::Active, next_epoch, count);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Unconditionally transitions to the absorbing [`FaultBlkPhase::Aborted`]
    /// state while preserving the current epoch and injected count.
    pub fn abort(&self) -> u32 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, epoch, count) = unpack_word(cur);
            if phase == FaultBlkPhase::Aborted {
                return epoch;
            }
            let next = pack_word(FaultBlkPhase::Aborted, epoch, count);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch,
                Err(observed) => cur = observed,
            }
        }
    }
}

/// Clamps a requested injection budget into `1..=MAX_FAULT_BUDGET`.
#[inline]
#[must_use]
pub const fn clamp_budget(budget: u32) -> u32 {
    if budget == 0 {
        1
    } else if budget > MAX_FAULT_BUDGET {
        MAX_FAULT_BUDGET
    } else {
        budget
    }
}
