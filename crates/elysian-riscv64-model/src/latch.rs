//! Single-word lock-free absorbing fault latch for `elysian-riscv64-model`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::error::ModelError;

/// Ready bit (`bit 0`).
pub const RISCV64_READY_BIT: u64 = 1;
/// Absorbing fault bit (`bit 1`).
pub const RISCV64_FAULT_BIT: u64 = 2;
/// Monotonic epoch increment step (`bit 2`).
pub const RISCV64_EPOCH_STEP: u64 = 4;

/// Lock-free state latch whose fault bit is permanently absorbing once set.
#[derive(Debug)]
pub struct AtomicRiscv64Latch {
    word: AtomicU64,
}

impl Default for AtomicRiscv64Latch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicRiscv64Latch {
    /// Creates a new uninitialized latch (`0`).
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a new uninitialized latch (`0`) under Loom.
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Marks the model ready unless the absorbing fault bit is already set.
    pub fn mark_ready(&self) -> Result<u64, ModelError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & RISCV64_FAULT_BIT) != 0 {
                return Err(ModelError::Faulted);
            }
            let next = (cur | RISCV64_READY_BIT).wrapping_add(RISCV64_EPOCH_STEP);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next >> 2),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and clears the ready bit.
    pub fn fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next =
                ((cur & !RISCV64_READY_BIT) | RISCV64_FAULT_BIT).wrapping_add(RISCV64_EPOCH_STEP);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next >> 2,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` when the ready bit is set and the fault bit is clear.
    pub fn is_ready(&self) -> bool {
        let w = self.word.load(Ordering::Acquire);
        (w & RISCV64_READY_BIT) != 0 && (w & RISCV64_FAULT_BIT) == 0
    }

    /// Returns `true` once the absorbing fault bit has been latched.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & RISCV64_FAULT_BIT) != 0
    }
}
