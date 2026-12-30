//! Lock-free single-word verification commit latch with absorbing fault flag.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit in [`AtomicBackendVerifyLatch`].
pub const BACKEND_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Lower 32-bit verified bitstream counter mask.
pub const BACKEND_COUNT_MASK: u64 = 0xFFFF_FFFF;

/// Packs `(faulted, count)` into one `u64` word.
#[inline]
#[must_use]
pub const fn pack_verify_latch(faulted: bool, count: u32) -> u64 {
    (if faulted { BACKEND_FAULT_BIT } else { 0 }) | (count as u64)
}

/// Unpacks `(faulted, count)` from one `u64` word.
#[inline]
#[must_use]
pub const fn unpack_verify_latch(word: u64) -> (bool, u32) {
    (
        (word & BACKEND_FAULT_BIT) != 0,
        (word & BACKEND_COUNT_MASK) as u32,
    )
}

/// Lock-free verification counter with a permanent absorbing fault bit.
pub struct AtomicBackendVerifyLatch {
    state: AtomicU64,
}

impl AtomicBackendVerifyLatch {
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
        unpack_verify_latch(self.state.load(Ordering::Acquire))
    }

    /// Increments the verified count (saturating at `u32::MAX`) while preserving any fault.
    pub fn record_verified(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, count) = unpack_verify_latch(cur);
            let next = pack_verify_latch(faulted, count.saturating_add(1));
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
        self.state.fetch_or(BACKEND_FAULT_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicBackendVerifyLatch {
    fn default() -> Self {
        Self::new()
    }
}
