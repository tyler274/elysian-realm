//! Single-word lock-free absorbing audit latch for Milestone M31 (`DAB-1561`).
//!
//! Packs `(violations: 32 bits, tripped: bit 62, sealed_clean: bit 63)` into
//! one `AtomicU64` so a concurrent `try_seal_clean()` can never mask a violation.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Mask covering the 32-bit violation counter.
pub const M31_VIOLATION_MASK: u64 = 0xFFFF_FFFF;
/// Absorbing violation-tripped flag (bit 62).
pub const M31_TRIPPED_BIT: u64 = 1u64 << 62;
/// Sealed-clean flag (bit 63; rejected whenever `tripped` or `violations > 0`).
pub const M31_SEALED_CLEAN_BIT: u64 = 1u64 << 63;

/// Packs `(violations, tripped, sealed_clean)` into one `u64` word.
#[inline]
#[must_use]
pub const fn pack_m31_latch(violations: u32, tripped: bool, sealed_clean: bool) -> u64 {
    (violations as u64)
        | (if tripped { M31_TRIPPED_BIT } else { 0 })
        | (if sealed_clean && !tripped && violations == 0 {
            M31_SEALED_CLEAN_BIT
        } else {
            0
        })
}

/// Unpacks one `u64` word into `(violations, tripped, sealed_clean)`.
#[inline]
#[must_use]
pub const fn unpack_m31_latch(word: u64) -> (u32, bool, bool) {
    (
        (word & M31_VIOLATION_MASK) as u32,
        (word & M31_TRIPPED_BIT) != 0,
        (word & M31_SEALED_CLEAN_BIT) != 0,
    )
}

/// Lock-free single-word M31 audit verdict latch.
pub struct AtomicM31AuditLatch {
    word: AtomicU64,
}

impl Default for AtomicM31AuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicM31AuditLatch {
    /// Creates an empty, unsealed latch.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an empty, unsealed latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(violations, tripped, sealed_clean)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (u32, bool, bool) {
        unpack_m31_latch(self.word.load(Ordering::Acquire))
    }

    /// Records a security violation, permanently setting `tripped` and clearing
    /// `sealed_clean` atomically.
    pub fn record_violation(&self) -> u32 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (violations, _, _) = unpack_m31_latch(cur);
            let next_v = violations.saturating_add(1);
            let next = pack_m31_latch(next_v, true, false);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_v,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Attempts to seal the audit clean; returns `false` if any violation has
    /// been recorded.
    pub fn try_seal_clean(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (violations, tripped, sealed) = unpack_m31_latch(cur);
            if tripped || violations > 0 {
                return false;
            }
            if sealed {
                return true;
            }
            let next = pack_m31_latch(0, false, true);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn latch_violation_overrides_clean_seal() {
        let latch = AtomicM31AuditLatch::new();
        assert!(latch.try_seal_clean());
        assert_eq!(latch.snapshot(), (0, false, true));
        assert_eq!(latch.record_violation(), 1);
        assert_eq!(latch.snapshot(), (1, true, false));
        assert!(!latch.try_seal_clean());
    }
}
