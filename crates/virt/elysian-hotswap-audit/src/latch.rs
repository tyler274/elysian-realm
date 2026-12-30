//! Single-word lock-free hotplug quiesce and poison latch (`DAB-1430`).
//!
//! Packs state bits into one `AtomicU8`:
//! - bit 0 (`0x01`): [`LATCH_DMA_ACTIVE`]
//! - bit 1 (`0x02`): [`LATCH_QUIESCING`]
//! - bit 2 (`0x04`): [`LATCH_IOMMU_REVOKED`]
//! - bit 7 (`0x80`): [`LATCH_POISONED`] (strictly absorbing once set)

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// At least one DMA transaction is currently in flight.
pub const LATCH_DMA_ACTIVE: u8 = 0x01;
/// Device removal / hot-unplug quiesce sequence has started.
pub const LATCH_QUIESCING: u8 = 0x02;
/// Both IOMMU page-table unmap and IOTLB invalidation have completed.
pub const LATCH_IOMMU_REVOKED: u8 = 0x04;
/// Absorbing hardware/MMIO poison latch (`0xFFFF_FFFF` or surprise-pull fault).
pub const LATCH_POISONED: u8 = 0x80;

/// Pure scalar check for whether a DMA buffer may be recycled back to the allocator.
///
/// Buffer reuse is permitted if and only if no DMA is active AND, whenever the
/// device is quiescing or poisoned, the IOMMU/IOTLB revocation barrier has
/// already completed.
#[inline]
#[must_use]
pub const fn state_allows_dma_reuse(bits: u8) -> bool {
    if (bits & LATCH_DMA_ACTIVE) != 0 {
        return false;
    }
    if (bits & (LATCH_QUIESCING | LATCH_POISONED)) != 0 {
        return (bits & LATCH_IOMMU_REVOKED) != 0;
    }
    true
}

/// Lock-free state latch coordinating DMA flight, hot-unplug quiesce,
/// IOMMU/IOTLB revocation, and absorbing poison faults.
pub struct AtomicHotswapLatch {
    state: AtomicU8,
}

impl Default for AtomicHotswapLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicHotswapLatch {
    /// Creates a clean latch with no active DMA and no faults (non-Loom `const`).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Creates a clean latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Returns the raw state snapshot with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn raw(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Returns `true` once the absorbing poison latch has fired.
    #[inline]
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        (self.raw() & LATCH_POISONED) != 0
    }

    /// Returns `true` only when reusing a DMA buffer cannot race an active or
    /// unrevoked device.
    #[inline]
    #[must_use]
    pub fn can_reuse_dma_buffer(&self) -> bool {
        state_allows_dma_reuse(self.raw())
    }

    /// Starts a new DMA flight; fails closed if quiescing, revoked, or poisoned.
    #[must_use]
    pub fn try_begin_dma(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & (LATCH_QUIESCING | LATCH_IOMMU_REVOKED | LATCH_POISONED)) != 0 {
                return false;
            }
            let next = cur | LATCH_DMA_ACTIVE;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Marks the active DMA transaction drained (clears [`LATCH_DMA_ACTIVE`]).
    pub fn complete_dma(&self) {
        self.state.fetch_and(!LATCH_DMA_ACTIVE, Ordering::AcqRel);
    }

    /// Enters hot-unplug quiesce mode (blocks any new DMA submission).
    pub fn begin_quiesce(&self) {
        self.state.fetch_or(LATCH_QUIESCING, Ordering::AcqRel);
    }

    /// Records completion of both IOMMU unmap and IOTLB invalidation barriers.
    ///
    /// Returns `false` if DMA is still marked active, keeping the revocation
    /// bit unset until inflight transfers quiesce.
    #[must_use]
    pub fn try_mark_iommu_revoked(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_DMA_ACTIVE) != 0 {
                return false;
            }
            let next = cur | LATCH_IOMMU_REVOKED;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently sets [`LATCH_POISONED`] (and [`LATCH_QUIESCING`]).
    ///
    /// Once latched, no transition can clear [`LATCH_POISONED`] or admit new DMA.
    pub fn latch_poison(&self) {
        self.state
            .fetch_or(LATCH_POISONED | LATCH_QUIESCING, Ordering::AcqRel);
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn latch_enforces_revoke_before_reuse_and_absorbing_poison() {
        let latch = AtomicHotswapLatch::new();
        assert!(latch.can_reuse_dma_buffer());
        assert!(latch.try_begin_dma());
        assert!(!latch.can_reuse_dma_buffer());

        // Cannot revoke IOMMU while DMA is still marked active.
        latch.begin_quiesce();
        assert!(!latch.try_mark_iommu_revoked());
        assert!(!latch.try_begin_dma());
        assert!(!latch.can_reuse_dma_buffer());

        // Draining DMA still keeps reuse blocked until revocation completes.
        latch.complete_dma();
        assert!(!latch.can_reuse_dma_buffer());
        assert!(latch.try_mark_iommu_revoked());
        assert!(latch.can_reuse_dma_buffer());

        // Poison is strictly absorbing and blocks new DMA forever.
        latch.latch_poison();
        assert!(latch.is_poisoned());
        assert!(!latch.try_begin_dma());
        assert!(latch.can_reuse_dma_buffer());
    }

    #[test]
    fn poison_without_revoke_blocks_reuse_fail_closed() {
        let latch = AtomicHotswapLatch::new();
        latch.latch_poison();
        assert!(latch.is_poisoned());
        assert!(!latch.can_reuse_dma_buffer());
        assert!(latch.try_mark_iommu_revoked());
        assert!(latch.is_poisoned());
        assert!(latch.can_reuse_dma_buffer());
    }
}
