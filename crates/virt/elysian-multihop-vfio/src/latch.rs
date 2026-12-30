//! Single-word lock-free absorbing latch for 2-hop passthrough revocation.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Bit set when the device is bound at `L0 -> L1`.
pub const LATCH_L0_L1_BOUND: u64 = 0x0000_0000_0000_0001_u64;
/// Bit set when the device is bound at `L1 -> L2`.
pub const LATCH_L1_L2_BOUND: u64 = 0x0000_0000_0000_0002_u64;
/// Bit set once L2 DMA is quiesced.
pub const LATCH_L2_QUIESCED: u64 = 0x0000_0000_0000_0004_u64;
/// Bit set once L2 IOTLB entries are invalidated.
pub const LATCH_L2_IOTLB_INV: u64 = 0x0000_0000_0000_0008_u64;
/// Bit set once L1 DMA is quiesced.
pub const LATCH_L1_QUIESCED: u64 = 0x0000_0000_0000_0010_u64;
/// Bit set once L1 IOTLB entries are invalidated.
pub const LATCH_L1_IOTLB_INV: u64 = 0x0000_0000_0000_0020_u64;
/// Bit set once the device has safely returned to host ownership.
pub const LATCH_RESTORED: u64 = 0x0000_0000_0000_0040_u64;
/// Absorbing fault bit; once set, binds and host restores are permanently blocked.
pub const LATCH_FAULTED: u64 = 0x8000_0000_0000_0000_u64;
/// Combined mask of all four revocation bits required before host restoration.
pub const LATCH_REVOKE_ALL_MASK: u64 = 0x0000_0000_0000_003C_u64;

/// Lock-free single-word latch coordinating concurrent 2-hop revocation and faults.
pub struct AtomicMultihopLatch {
    state: AtomicU64,
}

impl Default for AtomicMultihopLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicMultihopLatch {
    /// Creates an empty latch with no hops bound and no faults set.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an empty latch under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads the current raw latch word with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// Pure predicate: `true` iff `state` permits host restoration.
    #[must_use]
    pub const fn can_restore_word(state: u64) -> bool {
        (state & LATCH_FAULTED) == 0 && (state & LATCH_REVOKE_ALL_MASK) == LATCH_REVOKE_ALL_MASK
    }

    /// Returns `true` iff the current latch word permits host restoration.
    #[must_use]
    pub fn can_restore_host(&self) -> bool {
        Self::can_restore_word(self.load())
    }

    /// Absorbs a fault unconditionally; never clears `LATCH_FAULTED`.
    pub fn trip_fault(&self) -> u64 {
        self.state.fetch_or(LATCH_FAULTED, Ordering::AcqRel) | LATCH_FAULTED
    }

    /// Attempts to bind `L0 -> L1`; fails if faulted or already bound.
    pub fn try_bind_l0_l1(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & (LATCH_FAULTED | LATCH_L0_L1_BOUND | LATCH_RESTORED)) != 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | LATCH_L0_L1_BOUND,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Attempts to bind `L1 -> L2`; requires `L0 -> L1` bound and no fault.
    pub fn try_bind_l1_l2(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & (LATCH_FAULTED | LATCH_L1_L2_BOUND | LATCH_RESTORED)) != 0 {
                return false;
            }
            if (cur & LATCH_L0_L1_BOUND) == 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | LATCH_L1_L2_BOUND,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Records that L2 DMA is quiesced.
    pub fn record_l2_quiesced(&self) -> u64 {
        self.state.fetch_or(LATCH_L2_QUIESCED, Ordering::AcqRel) | LATCH_L2_QUIESCED
    }

    /// Records that L2 IOTLB invalidation finished (requires L2 DMA quiesced).
    pub fn record_l2_iotlb_invalidated(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_FAULTED) != 0 || (cur & LATCH_L2_QUIESCED) == 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | LATCH_L2_IOTLB_INV,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Records that L1 DMA is quiesced (requires L2 DMA quiesced and IOTLB invalidated).
    pub fn record_l1_quiesced(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_FAULTED) != 0
                || (cur & (LATCH_L2_QUIESCED | LATCH_L2_IOTLB_INV))
                    != (LATCH_L2_QUIESCED | LATCH_L2_IOTLB_INV)
            {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | LATCH_L1_QUIESCED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Records that L1 IOTLB invalidation finished (requires L1 DMA quiesced).
    pub fn record_l1_iotlb_invalidated(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_FAULTED) != 0 || (cur & LATCH_L1_QUIESCED) == 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | LATCH_L1_IOTLB_INV,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Attempts to transition to `LATCH_RESTORED` iff all four revocation bits
    /// are set and `LATCH_FAULTED` is clear.
    pub fn try_mark_restored(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if !Self::can_restore_word(cur) || (cur & LATCH_RESTORED) != 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | LATCH_RESTORED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn latch_enforces_order_and_absorbing_fault() {
        let latch = AtomicMultihopLatch::new();
        assert!(!latch.try_bind_l1_l2());
        assert!(latch.try_bind_l0_l1());
        assert!(latch.try_bind_l1_l2());
        assert!(!latch.record_l2_iotlb_invalidated());
        assert!(!latch.record_l1_quiesced());
        latch.record_l2_quiesced();
        assert!(latch.record_l2_iotlb_invalidated());
        assert!(!latch.record_l1_iotlb_invalidated());
        assert!(latch.record_l1_quiesced());
        assert!(!latch.try_mark_restored());
        assert!(latch.record_l1_iotlb_invalidated());
        assert!(latch.can_restore_host());
        assert!(latch.try_mark_restored());
        assert!(!latch.try_mark_restored());

        let faulted = AtomicMultihopLatch::new();
        assert!(faulted.try_bind_l0_l1());
        let w = faulted.trip_fault();
        assert_ne!(w & LATCH_FAULTED, 0);
        assert!(!faulted.try_bind_l1_l2());
        assert!(!faulted.try_mark_restored());
    }
}
