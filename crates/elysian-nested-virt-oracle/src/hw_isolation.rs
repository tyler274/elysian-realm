//! Nested MMIO poison rejection and `L0`/`L1`/`L2` DMA isolation invariants
//! (`DAB-608`, `DAB-1213`).

use crate::matrix::OracleError;

/// Canonical 4 KiB page granularity used for range alignment checks.
pub const PAGE_SIZE_BYTES: u64 = 4096;

/// All-ones hot-unplug / bus-fault sentinel for 32-bit nested MMIO reads.
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;

/// All-ones hot-unplug / bus-fault sentinel for 64-bit nested MMIO reads.
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Half-open 4 KiB page-aligned physical address range `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysRange {
    /// Inclusive page-aligned start address.
    pub start: u64,
    /// Exclusive page-aligned end address (`> start`).
    pub end: u64,
}

impl PhysRange {
    /// Constructs a validated non-empty 4 KiB-aligned range with overflow checking.
    pub const fn from_start_len(start: u64, len: u64) -> Result<Self, OracleError> {
        let mask = PAGE_SIZE_BYTES - 1;
        if len == 0 || (start & mask) != 0 || (len & mask) != 0 {
            return Err(OracleError::InvalidRange);
        }
        match start.checked_add(len) {
            Some(end) => Ok(Self { start, end }),
            None => Err(OracleError::InvalidRange),
        }
    }

    /// Returns `true` iff `self` is non-empty and 4 KiB-aligned (`start < end`).
    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        let mask = PAGE_SIZE_BYTES - 1;
        self.start < self.end && (self.start & mask) == 0 && (self.end & mask) == 0
    }

    /// Returns `true` iff `self` and `other` share at least one byte.
    #[inline]
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Returns `true` iff `self` is wholly contained inside `outer`.
    #[inline]
    #[must_use]
    pub const fn contained_in(self, outer: Self) -> bool {
        self.start >= outer.start && self.end <= outer.end
    }
}

/// Rejects [`MMIO_POISON_32`] bus-fault / hot-unplug reads in nested MMIO paths.
#[inline]
pub const fn check_nested_mmio_read_u32(val: u32) -> Result<u32, OracleError> {
    if val == MMIO_POISON_32 {
        Err(OracleError::MmioPoison)
    } else {
        Ok(val)
    }
}

/// Rejects [`MMIO_POISON_64`] bus-fault / hot-unplug reads in nested MMIO paths.
#[inline]
pub const fn check_nested_mmio_read_u64(val: u64) -> Result<u64, OracleError> {
    if val == MMIO_POISON_64 {
        Err(OracleError::MmioPoison)
    } else {
        Ok(val)
    }
}

/// Enforces strict default-deny `L0`/`L1`/`L2` memory and DMA isolation:
/// - `l1_range` is disjoint from `l0_host_range`
/// - `l2_range` is disjoint from both `l0_host_range` and `l1_range`
/// - `l2_dma_mapping` is strictly contained in `l2_range`
pub const fn check_l1_l2_dma_isolation(
    l0_host_range: PhysRange,
    l1_range: PhysRange,
    l2_range: PhysRange,
    l2_dma_mapping: PhysRange,
) -> Result<(), OracleError> {
    if !l0_host_range.is_valid()
        || !l1_range.is_valid()
        || !l2_range.is_valid()
        || !l2_dma_mapping.is_valid()
    {
        return Err(OracleError::InvalidRange);
    }
    if l1_range.overlaps(l0_host_range)
        || l2_range.overlaps(l0_host_range)
        || l2_range.overlaps(l1_range)
    {
        return Err(OracleError::IsolationOverlap);
    }
    if !l2_dma_mapping.contained_in(l2_range) {
        return Err(OracleError::DmaOutOfBounds);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn mmio_poison_and_nested_dma_isolation_fail_closed() {
        assert_eq!(
            check_nested_mmio_read_u32(MMIO_POISON_32),
            Err(OracleError::MmioPoison)
        );
        assert_eq!(check_nested_mmio_read_u32(0x1234), Ok(0x1234));
        assert_eq!(
            check_nested_mmio_read_u64(MMIO_POISON_64),
            Err(OracleError::MmioPoison)
        );

        let l0 = PhysRange::from_start_len(0x0010_0000, 0x0010_0000).unwrap();
        let l1 = PhysRange::from_start_len(0x0100_0000, 0x0010_0000).unwrap();
        let l2 = PhysRange::from_start_len(0x0200_0000, 0x0010_0000).unwrap();
        let good_dma = PhysRange::from_start_len(0x0201_0000, 0x0000_2000).unwrap();
        assert!(check_l1_l2_dma_isolation(l0, l1, l2, good_dma).is_ok());

        let overlap_l1 = PhysRange::from_start_len(0x0108_0000, 0x0010_0000).unwrap();
        assert_eq!(
            check_l1_l2_dma_isolation(l0, l1, overlap_l1, good_dma),
            Err(OracleError::IsolationOverlap)
        );
        assert_eq!(
            check_l1_l2_dma_isolation(l0, l1, l2, l1),
            Err(OracleError::DmaOutOfBounds)
        );
        let inverted = PhysRange {
            start: 0x0202_0000,
            end: 0x0201_0000,
        };
        assert_eq!(
            check_l1_l2_dma_isolation(l0, l1, l2, inverted),
            Err(OracleError::InvalidRange)
        );
    }
}
