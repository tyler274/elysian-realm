//! Single-word lock-free readiness and absorbing fault latch for `elysian-win-abi`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::caps::WinAbiError;

/// Bit indicating the Windows/GDK capability probe is initialized and ready.
pub const ABI_READY_BIT: u64 = 1 << 0;
/// Absorbing bit indicating a permanent ABI negotiation or runtime fault.
pub const ABI_FAULT_BIT: u64 = 1 << 1;
/// Monotonic epoch step stored in the upper 62 bits.
pub const ABI_EPOCH_STEP: u64 = 1 << 2;

/// Single-word lock-free latch enforcing permanent fault absorption.
pub struct AtomicWinAbiLatch {
    word: AtomicU64,
}

impl Default for AtomicWinAbiLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicWinAbiLatch {
    /// Creates an uninitialized latch (epoch 0).
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an uninitialized latch under Loom model checking.
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Marks the ABI ready unless permanently faulted.
    pub fn mark_ready(&self) -> Result<u64, WinAbiError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & ABI_FAULT_BIT) != 0 {
                return Err(WinAbiError::Faulted);
            }
            if (cur & ABI_READY_BIT) != 0 {
                return Ok(cur >> 2);
            }
            let next = cur.saturating_add(ABI_EPOCH_STEP) | ABI_READY_BIT;
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next >> 2),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Clears the ready bit without clearing any latched fault bit.
    pub fn reset_ready(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(ABI_EPOCH_STEP) & !ABI_READY_BIT;
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and clears readiness.
    pub fn fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur.saturating_add(ABI_EPOCH_STEP) & !ABI_READY_BIT) | ABI_FAULT_BIT;
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` when ready and not faulted.
    pub fn is_ready(&self) -> bool {
        let w = self.word.load(Ordering::Acquire);
        (w & ABI_READY_BIT) != 0 && (w & ABI_FAULT_BIT) == 0
    }

    /// Returns `true` when the fault bit is permanently latched.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & ABI_FAULT_BIT) != 0
    }
}
