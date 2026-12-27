//! Single-word lock-free initialization and absorbing fault latch for `elysian-sys`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::error::ElysiaError;

/// Bit indicating `elysian-rt` bootstrap completed successfully.
pub const SYS_READY_BIT: u64 = 1;
/// Absorbing bit indicating a permanent runtime or syscall boundary fault.
pub const SYS_FAULT_BIT: u64 = 2;
/// Monotonic epoch step in upper 62 bits.
pub const SYS_EPOCH_STEP: u64 = 4;

/// Lock-free absorbing latch for zero-`libc` runtime initialization.
pub struct AtomicSysLatch {
    word: AtomicU64,
}

impl Default for AtomicSysLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSysLatch {
    /// Creates an uninitialized latch.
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

    /// Marks the runtime ready unless permanently faulted.
    pub fn mark_ready(&self) -> Result<u64, ElysiaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & SYS_FAULT_BIT) != 0 {
                return Err(ElysiaError::eio());
            }
            if (cur & SYS_READY_BIT) != 0 {
                return Ok(cur >> 2);
            }
            let next = cur.saturating_add(SYS_EPOCH_STEP) | SYS_READY_BIT;
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next >> 2),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and clears readiness.
    pub fn fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur.saturating_add(SYS_EPOCH_STEP) & !SYS_READY_BIT) | SYS_FAULT_BIT;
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
        (w & SYS_READY_BIT) != 0 && (w & SYS_FAULT_BIT) == 0
    }

    /// Returns `true` when permanently faulted.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & SYS_FAULT_BIT) != 0
    }
}
