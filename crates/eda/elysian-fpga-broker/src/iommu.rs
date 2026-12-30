//! IOMMU PR/DFX region binding and isolation contract for `elysian-fpga-broker`.

/// Required page alignment for IOMMU-isolated PR regions (4 KiB).
pub const PR_REGION_PAGE_SIZE: u64 = 4096;

/// All-ones 32-bit PCIe/MMIO poison address sentinel.
pub const BROKER_POISON_ADDR_32: u64 = 0xFFFF_FFFF;

/// All-ones 64-bit poison address sentinel.
pub const BROKER_POISON_ADDR_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Pure-safe validator for a PR region IOVA range `[base_iova, base_iova + size)`.
#[must_use]
pub const fn validate_iova_range(base_iova: u64, size: u64, domain_id: u32) -> bool {
    if domain_id == 0 || base_iova == 0 || size == 0 {
        return false;
    }
    if base_iova == BROKER_POISON_ADDR_32 || base_iova == BROKER_POISON_ADDR_64 {
        return false;
    }
    if !base_iova.is_multiple_of(PR_REGION_PAGE_SIZE) || !size.is_multiple_of(PR_REGION_PAGE_SIZE) {
        return false;
    }
    let Some(end) = base_iova.checked_add(size) else {
        return false;
    };
    end > base_iova
}

/// Returns `true` if half-open ranges `[a_base, a_base + a_size)` and
/// `[b_base, b_base + b_size)` overlap (overflow-safe).
#[must_use]
pub const fn ranges_overlap(a_base: u64, a_size: u64, b_base: u64, b_size: u64) -> bool {
    let Some(a_end) = a_base.checked_add(a_size) else {
        return true;
    };
    let Some(b_end) = b_base.checked_add(b_size) else {
        return true;
    };
    a_base < b_end && b_base < a_end
}

/// IOMMU isolation descriptor bound to one brokered PR/DFX slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuBinding {
    /// Non-zero IOMMU domain identifier.
    pub domain_id: u32,
    /// Page-aligned base IOVA.
    pub base_iova: u64,
    /// Page-aligned region size in bytes.
    pub size: u64,
    /// `true` once in-flight DMA has been drained/quiesced.
    pub dma_quiesced: bool,
    /// `true` once the IOMMU IOTLB has been invalidated post-quiesce.
    pub iotlb_invalidated: bool,
}

impl IommuBinding {
    /// Validates and constructs a new IOMMU region binding.
    #[must_use]
    pub const fn new(domain_id: u32, base_iova: u64, size: u64) -> Option<Self> {
        if !validate_iova_range(base_iova, size, domain_id) {
            return None;
        }
        Some(Self {
            domain_id,
            base_iova,
            size,
            dma_quiesced: false,
            iotlb_invalidated: false,
        })
    }

    /// Marks DMA drained/quiesced.
    pub fn quiesce_dma(&mut self) {
        self.dma_quiesced = true;
    }

    /// Records IOTLB invalidation (requires prior DMA quiesce).
    pub fn invalidate_iotlb(&mut self) -> bool {
        if !self.dma_quiesced {
            return false;
        }
        self.iotlb_invalidated = true;
        true
    }

    /// Returns `true` strictly when DMA is quiesced and IOTLB has been invalidated.
    #[must_use]
    pub const fn is_isolated_for_swap(&self) -> bool {
        self.dma_quiesced && self.iotlb_invalidated
    }

    /// Releases isolation for active operation after reconfiguration completes.
    pub fn release_for_active(&mut self) -> bool {
        if !self.is_isolated_for_swap() {
            return false;
        }
        self.dma_quiesced = false;
        self.iotlb_invalidated = false;
        true
    }
}
