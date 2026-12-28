//! Lock-free absorbing corpus oracle fault and epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once a corpus oracle failure is latched.
pub const CORPUS_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit corpus epoch stored in bits `32..=62`.
pub const CORPUS_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit corpus epoch after shifting right by [`CORPUS_EPOCH_SHIFT`].
pub const CORPUS_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit evaluated-entry count stored in bits `0..=31`.
pub const CORPUS_COUNT_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, evaluated_count, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_corpus_latch(epoch: u32, evaluated_count: u32, faulted: bool) -> u64 {
    let fault = if faulted { CORPUS_FAULT_BIT } else { 0 };
    let ep = ((epoch & CORPUS_EPOCH_MASK) as u64) << CORPUS_EPOCH_SHIFT;
    fault | ep | (evaluated_count as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, evaluated_count, faulted)`.
#[must_use]
pub const fn unpack_corpus_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & CORPUS_FAULT_BIT) != 0;
    let epoch = ((raw >> CORPUS_EPOCH_SHIFT) as u32) & CORPUS_EPOCH_MASK;
    let evaluated_count = (raw as u32) & CORPUS_COUNT_MASK;
    (epoch, evaluated_count, faulted)
}

/// Single-word atomic latch guarding corpus evaluation runs.
pub struct AtomicCorpusLatch {
    state: AtomicU64,
}

impl AtomicCorpusLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(epoch: u32, evaluated_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_corpus_latch(epoch, evaluated_count, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(epoch: u32, evaluated_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_corpus_latch(epoch, evaluated_count, false)),
        }
    }

    /// Increments the evaluated-entry count while preserving any latched fault.
    pub fn record_evaluated(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, count, faulted) = unpack_corpus_latch(cur);
            let next = pack_corpus_latch(epoch, count.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_corpus_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(CORPUS_FAULT_BIT, Ordering::AcqRel);
        unpack_corpus_latch(prev | CORPUS_FAULT_BIT)
    }

    /// Returns the current `(epoch, evaluated_count, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_corpus_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & CORPUS_FAULT_BIT) != 0
    }
}

impl Default for AtomicCorpusLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
