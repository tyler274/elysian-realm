//! Lock-free absorbing lowering fault and epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once a lowering policy fault is latched.
pub const LOWERING_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit lowering epoch stored in bits `32..=62`.
pub const LOWERING_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit lowering epoch after shifting right by [`LOWERING_EPOCH_SHIFT`].
pub const LOWERING_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit lowered derivation count stored in bits `0..=31`.
pub const LOWERING_COUNT_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, lowered_count, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_lowering_latch(epoch: u32, lowered_count: u32, faulted: bool) -> u64 {
    let fault = if faulted { LOWERING_FAULT_BIT } else { 0 };
    let ep = ((epoch & LOWERING_EPOCH_MASK) as u64) << LOWERING_EPOCH_SHIFT;
    fault | ep | (lowered_count as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, lowered_count, faulted)`.
#[must_use]
pub const fn unpack_lowering_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & LOWERING_FAULT_BIT) != 0;
    let epoch = ((raw >> LOWERING_EPOCH_SHIFT) as u32) & LOWERING_EPOCH_MASK;
    let lowered_count = (raw as u32) & LOWERING_COUNT_MASK;
    (epoch, lowered_count, faulted)
}

/// Single-word atomic latch guarding concurrent IR lowering runs.
pub struct AtomicLoweringLatch {
    state: AtomicU64,
}

impl AtomicLoweringLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(epoch: u32, lowered_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_lowering_latch(epoch, lowered_count, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(epoch: u32, lowered_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_lowering_latch(epoch, lowered_count, false)),
        }
    }

    /// Increments the lowered count while preserving any latched fault.
    pub fn record_lowered(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, count, faulted) = unpack_lowering_latch(cur);
            let next = pack_lowering_latch(epoch, count.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_lowering_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(LOWERING_FAULT_BIT, Ordering::AcqRel);
        unpack_lowering_latch(prev | LOWERING_FAULT_BIT)
    }

    /// Returns the current `(epoch, lowered_count, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_lowering_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & LOWERING_FAULT_BIT) != 0
    }
}

impl Default for AtomicLoweringLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
