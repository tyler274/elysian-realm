// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lock-free single-word absorbing security-audit latch (`DAB-1609`, `DAB-1213`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

const TRIPPED_BIT: u64 = 1u64 << 63;
const SEALED_CLEAN_BIT: u64 = 1u64 << 62;
const COUNT_MASK: u64 = 0xFFFF_FFFF;

/// Packs `(findings, tripped, sealed_clean)` into a single 64-bit word.
///
/// Whenever `tripped` is set or `findings > 0`, `sealed_clean` is unconditionally
/// cleared so a faulted audit can never report clean.
#[inline]
#[must_use]
pub const fn pack_m33_latch(findings: u32, tripped: bool, sealed_clean: bool) -> u64 {
    let mut word = findings as u64;
    if tripped {
        word |= TRIPPED_BIT;
    }
    if sealed_clean && !tripped && findings == 0 {
        word |= SEALED_CLEAN_BIT;
    }
    word
}

/// Unpacks a 64-bit latch word into `(findings, tripped, sealed_clean)`.
#[inline]
#[must_use]
pub const fn unpack_m33_latch(word: u64) -> (u32, bool, bool) {
    let findings = (word & COUNT_MASK) as u32;
    let tripped = (word & TRIPPED_BIT) != 0;
    let sealed_clean = (word & SEALED_CLEAN_BIT) != 0 && !tripped && findings == 0;
    (findings, tripped, sealed_clean)
}

/// Single-word atomic latch where any recorded finding permanently overrides
/// any prior or future clean seal.
#[derive(Debug)]
pub struct AtomicM33AuditLatch {
    word: AtomicU64,
}

impl Default for AtomicM33AuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicM33AuditLatch {
    /// Creates an empty, unsealed latch.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an empty, unsealed latch (Loom build).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(findings, tripped, sealed_clean)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (u32, bool, bool) {
        unpack_m33_latch(self.word.load(Ordering::Acquire))
    }

    /// Records a security finding, permanently tripping the latch and clearing
    /// `sealed_clean` atomically.
    pub fn record_finding(&self) -> u32 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (findings, _, _) = unpack_m33_latch(cur);
            let next_f = findings.saturating_add(1);
            let next = pack_m33_latch(next_f, true, false);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_f,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Attempts to seal the audit clean; fails closed if any finding was logged.
    pub fn try_seal_clean(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (findings, tripped, sealed) = unpack_m33_latch(cur);
            if tripped || findings > 0 {
                return false;
            }
            if sealed {
                return true;
            }
            let next = pack_m33_latch(0, false, true);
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
    fn finding_permanently_overrides_clean_seal() {
        let latch = AtomicM33AuditLatch::new();
        assert!(latch.try_seal_clean());
        assert_eq!(latch.snapshot(), (0, false, true));
        assert_eq!(latch.record_finding(), 1);
        assert_eq!(latch.snapshot(), (1, true, false));
        assert!(!latch.try_seal_clean());
        assert_eq!(latch.record_finding(), 2);
        assert_eq!(latch.snapshot(), (2, true, false));
    }
}
