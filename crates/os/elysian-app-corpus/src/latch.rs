// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lock-free absorbing fault/epoch latch for corpus execution state.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault flag in bit 0 of the packed latch word.
pub const CORPUS_FAULT_BIT: u64 = 1;
/// Left-shift applied to the 63-bit monotonic epoch counter.
pub const CORPUS_EPOCH_SHIFT: u32 = 1;
/// Maximum representable 63-bit epoch counter value.
pub const MAX_CORPUS_EPOCH: u64 = 9_223_372_036_854_775_807;

/// Pack `(faulted, epoch)` into one 64-bit word (clamping `epoch`).
#[inline]
#[must_use]
pub const fn pack_corpus_latch(faulted: bool, epoch: u64) -> u64 {
    let clamped = if epoch > MAX_CORPUS_EPOCH {
        MAX_CORPUS_EPOCH
    } else {
        epoch
    };
    (clamped << CORPUS_EPOCH_SHIFT) | (if faulted { CORPUS_FAULT_BIT } else { 0 })
}

/// Unpack a 64-bit latch word into `(faulted, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_corpus_latch(word: u64) -> (bool, u64) {
    ((word & CORPUS_FAULT_BIT) != 0, word >> CORPUS_EPOCH_SHIFT)
}

/// Thread-safe latch whose fault bit can never be cleared once set.
pub struct AtomicCorpusLatch {
    word: AtomicU64,
}

impl Default for AtomicCorpusLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicCorpusLatch {
    /// Construct a clean unfaulted latch at epoch `0` (non-loom `const`).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Construct a clean unfaulted latch at epoch `0` (loom).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Read `(faulted, epoch)` with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        unpack_corpus_latch(self.word.load(Ordering::Acquire))
    }

    /// Monotonically increment the epoch while preserving any latched fault bit.
    pub fn bump_epoch(&self) -> u64 {
        loop {
            let cur = self.word.load(Ordering::Acquire);
            let (faulted, epoch) = unpack_corpus_latch(cur);
            let next_epoch = if epoch < MAX_CORPUS_EPOCH {
                epoch + 1
            } else {
                MAX_CORPUS_EPOCH
            };
            let next = pack_corpus_latch(faulted, next_epoch);
            if self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next_epoch;
            }
        }
    }

    /// Permanently latch the fault bit and advance the epoch if below `MAX_CORPUS_EPOCH`.
    pub fn latch_fault(&self) {
        loop {
            let cur = self.word.load(Ordering::Acquire);
            let (_, epoch) = unpack_corpus_latch(cur);
            let next_epoch = if epoch < MAX_CORPUS_EPOCH {
                epoch + 1
            } else {
                MAX_CORPUS_EPOCH
            };
            let next = pack_corpus_latch(true, next_epoch);
            if self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }
}
