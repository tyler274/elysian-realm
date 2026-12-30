// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wine/Proton `futex_waitv`, `NTSync` batch-wait, and KVM MMIO operand checks.

/// Linux `FUTEX_WAITV_MAX` ceiling (`128`).
pub const FUTEX_WAITV_MAX: u32 = 128;
/// Maximum `NTSync` objects accepted in a single wait batch (`64`).
pub const NTSYNC_MAX_BATCH: u32 = 64;

/// Validates `futex_waitv` vector length and non-zero flags sanity.
#[inline]
#[must_use]
pub const fn is_futex_waitv_safe(nr_futexes: u32, flags: u32, all_uaddrs_aligned: bool) -> bool {
    nr_futexes > 0 && nr_futexes <= FUTEX_WAITV_MAX && flags == 0 && all_uaddrs_aligned
}

/// Validates `NTSync` batch wait bounds and strictly ascending lock ordering
/// (prevents AB-BA deadlocks across duplicate/out-of-order object IDs).
#[inline]
#[must_use]
pub const fn is_ntsync_batch_safe(count: u32, strictly_ordered_unique_ids: bool) -> bool {
    count > 0 && count <= NTSYNC_MAX_BATCH && strictly_ordered_unique_ids
}

/// Closes `#5685` KVM MMIO write findings: requires `next_rip > rip` before
/// signaling `ioeventfd` and explicit decoded operand when `datamatch` is set.
#[inline]
#[must_use]
pub const fn is_mmio_ioeventfd_safe(
    rip: u64,
    next_rip: u64,
    has_datamatch: bool,
    operand_decoded: bool,
) -> bool {
    next_rip > rip && (!has_datamatch || operand_decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaming_kvm_bounds_and_mmio_decode() {
        assert!(is_futex_waitv_safe(16, 0, true));
        assert!(!is_futex_waitv_safe(0, 0, true));
        assert!(!is_futex_waitv_safe(129, 0, true));
        assert!(!is_futex_waitv_safe(4, 1, true));
        assert!(is_ntsync_batch_safe(8, true));
        assert!(!is_ntsync_batch_safe(65, true));
        assert!(!is_ntsync_batch_safe(2, false));
        assert!(is_mmio_ioeventfd_safe(0x1000, 0x1004, true, true));
        assert!(!is_mmio_ioeventfd_safe(0x1004, 0x1004, false, false));
        assert!(!is_mmio_ioeventfd_safe(0x1000, 0x1004, true, false));
    }
}
