//! Nested AMD-Vi vIOMMU domain binding and strict 2-hop DMA revocation model.

use alloc::vec::Vec;

/// Standard 4 KiB IOVA page size.
pub const IOVA_PAGE_SIZE: u64 = 4096;
/// Maximum supported 52-bit physical/IOVA address ceiling (AMD-Vi / Zen 5).
pub const IOVA_MAX_ADDR: u64 = 0x000F_FFFF_FFFF_FFFF_u64;
/// 32-bit PCIe/MMIO poison sentinel (`0xFFFF_FFFF`).
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF_u32;
/// 64-bit PCIe/MMIO poison sentinel (`0xFFFF_FFFF_FFFF_FFFF`).
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF_u64;
/// Maximum concurrent tracked IOVA mappings per nested vIOMMU instance.
pub const VIOMMU_MAX_MAPPINGS: usize = 64;

/// DMA permission bits for an IOVA mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaPerm {
    /// Device may read from guest memory.
    ReadOnly,
    /// Device may write to guest memory.
    WriteOnly,
    /// Device may read and write guest memory.
    ReadWrite,
}

/// Errors produced by nested AMD-Vi vIOMMU operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViommuError {
    /// IOVA start address is not aligned to `IOVA_PAGE_SIZE`.
    UnalignedIova,
    /// Mapping length is not aligned to `IOVA_PAGE_SIZE`.
    UnalignedLen,
    /// Mapping length is zero.
    ZeroLen,
    /// IOVA or length equals a PCIe/MMIO poison sentinel.
    PoisonedValue,
    /// `iova + len` overflows `u64` or exceeds `IOVA_MAX_ADDR`.
    AddressOverflow,
    /// Supplied domain ID is zero or mismatches this vIOMMU's domain pair.
    DomainMismatch,
    /// Active mapping count reached `VIOMMU_MAX_MAPPINGS`.
    CapacityExceeded,
    /// Requested range overlaps an active (unreclaimed) mapping.
    OverlappingMapping,
    /// Requested IOVA mapping does not exist.
    MappingNotFound,
    /// Attempted to advance revocation out of L2-then-L1 order.
    HopOrderViolation,
    /// Attempted to invalidate IOTLB or reclaim before DMA quiescence.
    NotQuiesced,
    /// Attempted to reclaim before both L2 and L1 IOTLBs were invalidated.
    IotlbNotInvalidated,
    /// Mapping has already been reclaimed.
    AlreadyReclaimed,
}

/// A single tracked 2-hop IOVA mapping inside `NestedViommu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IovaMapping {
    /// Page-aligned guest/nested IOVA base address.
    pub iova: u64,
    /// Non-zero page-aligned length in bytes.
    pub len: u64,
    /// Bound L1 AMD-Vi domain ID.
    pub l1_domain: u16,
    /// Bound L2 nested AMD-Vi domain ID.
    pub l2_domain: u16,
    /// Permitted DMA direction.
    pub perm: DmaPerm,
    /// True once L2 DMA targeting this range has been quiesced.
    pub l2_quiesced: bool,
    /// True once L2 IOTLB entries for this range have been invalidated.
    pub l2_iotlb_invalidated: bool,
    /// True once L1 DMA targeting this range has been quiesced.
    pub l1_quiesced: bool,
    /// True once L1 IOTLB entries for this range have been invalidated.
    pub l1_iotlb_invalidated: bool,
    /// True once this mapping has been safely reclaimed for page reuse.
    pub reclaimed: bool,
}

impl IovaMapping {
    /// Returns `true` iff both hops have quiesced DMA and invalidated IOTLBs.
    #[must_use]
    pub const fn fully_revoked(&self) -> bool {
        self.l2_quiesced
            && self.l2_iotlb_invalidated
            && self.l1_quiesced
            && self.l1_iotlb_invalidated
    }

    fn overlaps(&self, iova: u64, len: u64) -> bool {
        let Some(self_end) = self.iova.checked_add(self.len) else {
            return true;
        };
        let Some(other_end) = iova.checked_add(len) else {
            return true;
        };
        self.iova < other_end && iova < self_end
    }
}

/// Validates that `(iova, len)` is page-aligned, non-zero, non-poisoned, and
/// within `IOVA_MAX_ADDR`.
pub fn is_valid_iova_range(iova: u64, len: u64) -> Result<u64, ViommuError> {
    if iova == MMIO_POISON_64
        || iova == MMIO_POISON_32 as u64
        || len == MMIO_POISON_64
        || len == MMIO_POISON_32 as u64
    {
        return Err(ViommuError::PoisonedValue);
    }
    if len == 0 {
        return Err(ViommuError::ZeroLen);
    }
    if !iova.is_multiple_of(IOVA_PAGE_SIZE) {
        return Err(ViommuError::UnalignedIova);
    }
    if !len.is_multiple_of(IOVA_PAGE_SIZE) {
        return Err(ViommuError::UnalignedLen);
    }
    let end = iova.checked_add(len).ok_or(ViommuError::AddressOverflow)?;
    if end > IOVA_MAX_ADDR {
        return Err(ViommuError::AddressOverflow);
    }
    Ok(end)
}

/// Model of a 2-hop nested AMD-Vi vIOMMU enforcing strict DMA-domain revocation.
#[derive(Debug, Clone)]
pub struct NestedViommu {
    l1_domain: u16,
    l2_domain: u16,
    mappings: Vec<IovaMapping>,
    reclaimed_count: u64,
}

impl NestedViommu {
    /// Creates a new nested vIOMMU bound to distinct non-zero L1 and L2 domains.
    pub fn new(l1_domain: u16, l2_domain: u16) -> Result<Self, ViommuError> {
        if l1_domain == 0 || l2_domain == 0 {
            return Err(ViommuError::DomainMismatch);
        }
        Ok(Self {
            l1_domain,
            l2_domain,
            mappings: Vec::new(),
            reclaimed_count: 0,
        })
    }

    /// Returns the bound L1 domain ID.
    #[must_use]
    pub const fn l1_domain(&self) -> u16 {
        self.l1_domain
    }

    /// Returns the bound L2 domain ID.
    #[must_use]
    pub const fn l2_domain(&self) -> u16 {
        self.l2_domain
    }

    /// Returns the number of reclaimed mappings.
    #[must_use]
    pub const fn reclaimed_count(&self) -> u64 {
        self.reclaimed_count
    }

    /// Returns the number of non-reclaimed mappings currently tracked.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.mappings.iter().filter(|m| !m.reclaimed).count()
    }

    /// Maps a page-aligned IOVA range into both L1 and L2 domains.
    pub fn map_range(
        &mut self,
        iova: u64,
        len: u64,
        l1_domain: u16,
        l2_domain: u16,
        perm: DmaPerm,
    ) -> Result<(), ViommuError> {
        if l1_domain != self.l1_domain || l2_domain != self.l2_domain {
            return Err(ViommuError::DomainMismatch);
        }
        let _end = is_valid_iova_range(iova, len)?;
        if self.active_count() >= VIOMMU_MAX_MAPPINGS {
            return Err(ViommuError::CapacityExceeded);
        }
        if self
            .mappings
            .iter()
            .any(|m| !m.reclaimed && m.overlaps(iova, len))
        {
            return Err(ViommuError::OverlappingMapping);
        }
        self.mappings.push(IovaMapping {
            iova,
            len,
            l1_domain,
            l2_domain,
            perm,
            l2_quiesced: false,
            l2_iotlb_invalidated: false,
            l1_quiesced: false,
            l1_iotlb_invalidated: false,
            reclaimed: false,
        });
        Ok(())
    }

    fn find_active_mut(&mut self, iova: u64) -> Result<&mut IovaMapping, ViommuError> {
        let mut found_reclaimed = false;
        for entry in &mut self.mappings {
            if entry.iova == iova {
                if !entry.reclaimed {
                    return Ok(entry);
                }
                found_reclaimed = true;
            }
        }
        if found_reclaimed {
            Err(ViommuError::AlreadyReclaimed)
        } else {
            Err(ViommuError::MappingNotFound)
        }
    }

    /// Step 1: marks L2 DMA quiesced for `iova`.
    pub fn quiesce_l2_dma(&mut self, iova: u64) -> Result<(), ViommuError> {
        let entry = self.find_active_mut(iova)?;
        entry.l2_quiesced = true;
        Ok(())
    }

    /// Step 2: records L2 IOTLB invalidation (requires L2 DMA quiesced).
    pub fn invalidate_l2_iotlb(&mut self, iova: u64) -> Result<(), ViommuError> {
        let entry = self.find_active_mut(iova)?;
        if !entry.l2_quiesced {
            return Err(ViommuError::NotQuiesced);
        }
        entry.l2_iotlb_invalidated = true;
        Ok(())
    }

    /// Step 3: marks L1 DMA quiesced (requires L2 IOTLB already invalidated).
    pub fn quiesce_l1_dma(&mut self, iova: u64) -> Result<(), ViommuError> {
        let entry = self.find_active_mut(iova)?;
        if !entry.l2_quiesced || !entry.l2_iotlb_invalidated {
            return Err(ViommuError::HopOrderViolation);
        }
        entry.l1_quiesced = true;
        Ok(())
    }

    /// Step 4: records L1 IOTLB invalidation (requires L1 DMA quiesced).
    pub fn invalidate_l1_iotlb(&mut self, iova: u64) -> Result<(), ViommuError> {
        let entry = self.find_active_mut(iova)?;
        if !entry.l1_quiesced {
            return Err(ViommuError::NotQuiesced);
        }
        entry.l1_iotlb_invalidated = true;
        Ok(())
    }

    /// Step 5: reclaims `iova` only after both hops are quiesced and invalidated.
    pub fn reclaim_mapping(&mut self, iova: u64) -> Result<(), ViommuError> {
        let entry = self.find_active_mut(iova)?;
        if !entry.l2_quiesced || !entry.l1_quiesced {
            return Err(ViommuError::NotQuiesced);
        }
        if !entry.l2_iotlb_invalidated || !entry.l1_iotlb_invalidated {
            return Err(ViommuError::IotlbNotInvalidated);
        }
        entry.reclaimed = true;
        self.reclaimed_count = self.reclaimed_count.saturating_add(1);
        Ok(())
    }

    /// Returns `true` iff `(iova, len)` is valid and has no active overlap.
    #[must_use]
    pub fn can_reuse_iova(&self, iova: u64, len: u64) -> bool {
        if is_valid_iova_range(iova, len).is_err() {
            return false;
        }
        !self
            .mappings
            .iter()
            .any(|m| !m.reclaimed && m.overlaps(iova, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_and_poisoned_iova_ranges() {
        assert_eq!(
            is_valid_iova_range(MMIO_POISON_32 as u64, IOVA_PAGE_SIZE),
            Err(ViommuError::PoisonedValue)
        );
        assert_eq!(
            is_valid_iova_range(MMIO_POISON_64, IOVA_PAGE_SIZE),
            Err(ViommuError::PoisonedValue)
        );
        assert_eq!(is_valid_iova_range(0x1000, 0), Err(ViommuError::ZeroLen));
        assert_eq!(
            is_valid_iova_range(0x1001, IOVA_PAGE_SIZE),
            Err(ViommuError::UnalignedIova)
        );
        assert_eq!(
            is_valid_iova_range(0x1000, 512),
            Err(ViommuError::UnalignedLen)
        );
        assert_eq!(
            is_valid_iova_range(IOVA_MAX_ADDR - 0xfff, 0x2000),
            Err(ViommuError::AddressOverflow)
        );
    }

    #[test]
    fn enforces_strict_l2_then_l1_revocation_before_reuse() {
        let mut viommu = NestedViommu::new(1, 2).unwrap();
        viommu
            .map_range(0x10_000, 0x2000, 1, 2, DmaPerm::ReadWrite)
            .unwrap();
        assert!(!viommu.can_reuse_iova(0x11_000, 0x1000));
        assert_eq!(
            viommu.invalidate_l2_iotlb(0x10_000),
            Err(ViommuError::NotQuiesced)
        );
        assert_eq!(
            viommu.quiesce_l1_dma(0x10_000),
            Err(ViommuError::HopOrderViolation)
        );
        assert_eq!(
            viommu.reclaim_mapping(0x10_000),
            Err(ViommuError::NotQuiesced)
        );

        viommu.quiesce_l2_dma(0x10_000).unwrap();
        assert_eq!(
            viommu.quiesce_l1_dma(0x10_000),
            Err(ViommuError::HopOrderViolation)
        );
        viommu.invalidate_l2_iotlb(0x10_000).unwrap();
        assert_eq!(
            viommu.reclaim_mapping(0x10_000),
            Err(ViommuError::NotQuiesced)
        );

        viommu.quiesce_l1_dma(0x10_000).unwrap();
        assert_eq!(
            viommu.reclaim_mapping(0x10_000),
            Err(ViommuError::IotlbNotInvalidated)
        );
        viommu.invalidate_l1_iotlb(0x10_000).unwrap();
        viommu.reclaim_mapping(0x10_000).unwrap();

        assert_eq!(viommu.reclaimed_count(), 1);
        assert_eq!(viommu.active_count(), 0);
        assert!(viommu.can_reuse_iova(0x10_000, 0x2000));
        assert_eq!(
            viommu.reclaim_mapping(0x10_000),
            Err(ViommuError::AlreadyReclaimed)
        );
        viommu
            .map_range(0x10_000, 0x2000, 1, 2, DmaPerm::ReadOnly)
            .unwrap();
        assert_eq!(viommu.active_count(), 1);
    }

    #[test]
    fn enforces_domain_and_capacity_bounds() {
        assert_eq!(
            NestedViommu::new(0, 1).unwrap_err(),
            ViommuError::DomainMismatch
        );
        let mut viommu = NestedViommu::new(7, 9).unwrap();
        assert_eq!(
            viommu.map_range(0x1000, 0x1000, 8, 9, DmaPerm::ReadOnly),
            Err(ViommuError::DomainMismatch)
        );
        for i in 0..VIOMMU_MAX_MAPPINGS {
            viommu
                .map_range(
                    ((i as u64) + 1) * IOVA_PAGE_SIZE,
                    IOVA_PAGE_SIZE,
                    7,
                    9,
                    DmaPerm::ReadWrite,
                )
                .unwrap();
        }
        assert_eq!(
            viommu.map_range(0x100_000, IOVA_PAGE_SIZE, 7, 9, DmaPerm::ReadWrite),
            Err(ViommuError::CapacityExceeded)
        );
    }
}
