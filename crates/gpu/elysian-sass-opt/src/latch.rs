//! Lock-free single-word optimizer commit latch with permanent absorbing fault flag.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit in [`AtomicSassOptLatch`].
pub const OPT_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Lower 32-bit committed pass counter mask.
pub const OPT_COUNT_MASK: u64 = 0xFFFF_FFFF;

/// Packs `(faulted, count)` into one `u64` word.
#[inline]
#[must_use]
pub const fn pack_opt_latch(faulted: bool, count: u32) -> u64 {
    (if faulted { OPT_FAULT_BIT } else { 0 }) | (count as u64)
}

/// Unpacks `(faulted, count)` from one `u64` word.
#[inline]
#[must_use]
pub const fn unpack_opt_latch(word: u64) -> (bool, u32) {
    ((word & OPT_FAULT_BIT) != 0, (word & OPT_COUNT_MASK) as u32)
}

/// Lock-free optimizer pass counter with a permanent absorbing fault bit.
pub struct AtomicSassOptLatch {
    state: AtomicU64,
}

impl AtomicSassOptLatch {
    /// Creates a clean latch at `(false, 0)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, count)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32) {
        unpack_opt_latch(self.state.load(Ordering::Acquire))
    }

    /// Increments the committed pass count while preserving any latched fault.
    pub fn record_pass(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, count) = unpack_opt_latch(cur);
            let next = pack_opt_latch(faulted, count.saturating_add(1));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) {
        self.state.fetch_or(OPT_FAULT_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicSassOptLatch {
    fn default() -> Self {
        Self::new()
    }
}
