// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Nested AMD-Vi vIOMMU translation, poison, and L2-then-L1 revocation checks.

/// Standard 4 KiB IOVA page size.
pub const IOVA_PAGE_SIZE: u64 = 4096;
/// Maximum supported 52-bit physical/IOVA address ceiling (AMD-Vi / Zen 5).
pub const IOVA_MAX_ADDR: u64 = 0x000F_FFFF_FFFF_FFFF;
/// 32-bit PCIe/MMIO poison sentinel (`0xFFFF_FFFF`).
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;
/// 64-bit PCIe/MMIO poison sentinel (`0xFFFF_FFFF_FFFF_FFFF`).
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Maximum tracked concurrent/retained vIOMMU mapping slots.
pub const VIOMMU_MAX_SLOTS: usize = 64;

/// Returns `true` iff `(iova, len)` is non-zero, 4 KiB aligned, free of MMIO
/// poison sentinels, overflow-safe, and within `IOVA_MAX_ADDR`.
#[inline]
#[must_use]
pub const fn is_iova_escape_free(iova: u64, len: u64) -> bool {
    if iova == MMIO_POISON_64
        || iova == MMIO_POISON_32 as u64
        || len == MMIO_POISON_64
        || len == MMIO_POISON_32 as u64
    {
        return false;
    }
    if len == 0 || !iova.is_multiple_of(IOVA_PAGE_SIZE) || !len.is_multiple_of(IOVA_PAGE_SIZE) {
        return false;
    }
    match iova.checked_add(len) {
        Some(end) => end <= IOVA_MAX_ADDR,
        None => false,
    }
}

/// Enforces strict 2-hop revocation precedence:
/// `l2_quiesced -> l2_iotlb_inv -> l1_quiesced -> l1_iotlb_inv`.
#[inline]
#[must_use]
pub const fn is_revocation_order_valid(
    l2_quiesced: bool,
    l2_iotlb_inv: bool,
    l1_quiesced: bool,
    l1_iotlb_inv: bool,
) -> bool {
    (!l2_iotlb_inv || l2_quiesced)
        && (!l1_quiesced || (l2_quiesced && l2_iotlb_inv))
        && (!l1_iotlb_inv || (l2_quiesced && l2_iotlb_inv && l1_quiesced))
}

/// Returns `true` iff host restoration is strictly gated on all 4 revocation
/// steps, completed FLR, and zero latched faults.
#[inline]
#[must_use]
pub const fn is_restore_gate_complete(
    l2_quiesced: bool,
    l2_iotlb_inv: bool,
    l1_quiesced: bool,
    l1_iotlb_inv: bool,
    flr_completed: bool,
    faulted: bool,
) -> bool {
    !faulted
        && l2_quiesced
        && l2_iotlb_inv
        && l1_quiesced
        && l1_iotlb_inv
        && flr_completed
        && is_revocation_order_valid(l2_quiesced, l2_iotlb_inv, l1_quiesced, l1_iotlb_inv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viommu_escape_and_restore_gates() {
        assert!(is_iova_escape_free(0x2000, 0x4000));
        assert!(!is_iova_escape_free(MMIO_POISON_32 as u64, IOVA_PAGE_SIZE));
        assert!(!is_iova_escape_free(MMIO_POISON_64, IOVA_PAGE_SIZE));
        assert!(!is_iova_escape_free(IOVA_MAX_ADDR - 0x0fff, 0x2000));
        assert!(!is_revocation_order_valid(false, true, false, false));
        assert!(!is_revocation_order_valid(true, false, true, false));
        assert!(is_revocation_order_valid(true, true, true, true));
        assert!(!is_restore_gate_complete(
            true, true, true, true, false, false
        ));
        assert!(!is_restore_gate_complete(
            true, true, true, true, true, true
        ));
        assert!(is_restore_gate_complete(
            true, true, true, true, true, false
        ));
    }
}
