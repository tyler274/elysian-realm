//! Single-word lock-free absorbing fault latch for Milestone M37 audit runs.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Permanent absorbing fault bit (MSB).
pub const M37_FAULT_BIT: u64 = 1 << 63;
/// Mask extracting the lower 63-bit saturating finding epoch.
pub const M37_EPOCH_MASK: u64 = !M37_FAULT_BIT;

/// Single-word atomic audit latch with permanent absorbing fault semantics.
pub struct AtomicM37AuditLatch {
    word: AtomicU64,
}

impl Default for AtomicM37AuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicM37AuditLatch {
    /// Creates a clean latch with zero recorded findings.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a clean latch with zero recorded findings (Loom variant).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, epoch)` with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        let cur = self.word.load(Ordering::Acquire);
        ((cur & M37_FAULT_BIT) != 0, cur & M37_EPOCH_MASK)
    }

    /// Increments the finding epoch while preserving any absorbing fault bit.
    pub fn record_finding(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let fault = cur & M37_FAULT_BIT;
            let epoch = (cur & M37_EPOCH_MASK).saturating_add(1) & M37_EPOCH_MASK;
            let next = fault | epoch;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches `M37_FAULT_BIT` and bumps the epoch.
    pub fn latch_fault(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let epoch = (cur & M37_EPOCH_MASK).saturating_add(1) & M37_EPOCH_MASK;
            let next = M37_FAULT_BIT | epoch;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}
