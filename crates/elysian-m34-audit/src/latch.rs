// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Absorbing single-word atomic audit latch for Milestone M34 verification.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Clean-seal bit set when all M34 isolation invariants pass with zero faults.
pub const M34_SEALED_CLEAN_BIT: u64 = 1u64 << 62;
/// Absorbing violation bit; once set, clean sealing is permanently forbidden.
pub const M34_VIOLATION_TRIPPED_BIT: u64 = 1u64 << 63;

/// Lock-free absorbing latch ensuring violations always override clean seals.
pub struct AtomicM34AuditLatch {
    word: AtomicU64,
}

impl Default for AtomicM34AuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicM34AuditLatch {
    /// Creates an empty audit latch with zero violations and unsealed state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an empty audit latch under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Loads the packed latch word with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> u64 {
        self.word.load(Ordering::Acquire)
    }

    /// Records a violation, clears `M34_SEALED_CLEAN_BIT`, and latches
    /// `M34_VIOLATION_TRIPPED_BIT` permanently.
    pub fn record_violation(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let count = (cur & 0x3fff_ffff_ffff_ffff).saturating_add(1);
            let next = (count & 0x3fff_ffff_ffff_ffff) | M34_VIOLATION_TRIPPED_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Attempts to seal clean iff zero violations have been tripped.
    #[must_use]
    pub fn seal_clean(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & M34_VIOLATION_TRIPPED_BIT) != 0 || (cur & 0x3fff_ffff_ffff_ffff) != 0 {
                return false;
            }
            if (cur & M34_SEALED_CLEAN_BIT) != 0 {
                return true;
            }
            match self.word.compare_exchange_weak(
                cur,
                M34_SEALED_CLEAN_BIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn violation_overrides_clean_seal() {
        let latch = AtomicM34AuditLatch::new();
        assert!(latch.seal_clean());
        latch.record_violation();
        let snap = latch.snapshot();
        assert_ne!(snap & M34_VIOLATION_TRIPPED_BIT, 0);
        assert_eq!(snap & M34_SEALED_CLEAN_BIT, 0);
        assert!(!latch.seal_clean());
    }
}
