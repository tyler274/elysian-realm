//! Cross-vendor (`NVIDIA RTX 4090`, `AMD RADV`, `Mesa Lavapipe`) parity gate
//! for first-party GPU applications (`DAB-607`, `DAB-623`).

/// Bit flag for NVIDIA RTX 4090 (`AD102`, `sm_89`).
pub const VENDOR_BIT_NVIDIA: u8 = 1 << 0;
/// Bit flag for AMD RADV.
pub const VENDOR_BIT_RADV: u8 = 1 << 1;
/// Bit flag for Mesa Lavapipe.
pub const VENDOR_BIT_LAVAPIPE: u8 = 1 << 2;
/// Mask covering all three required Vulkan vendors (`NVIDIA | RADV | Lavapipe`).
pub const ALL_VENDORS_MASK: u8 = 7;

/// Fail-closed verdict across the 3-vendor parity matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VendorParityDecision {
    /// All three vendors passed with zero failures.
    AllVendorsVerified,
    /// No failures; unverified vendors are explicitly hardware-blocked.
    PartialWithHardwareBlock,
    /// Coverage incomplete without hardware-block justification.
    Incomplete,
    /// One or more vendors failed or invalid/contradictory masks supplied.
    Rejected,
}

/// Evaluates cross-vendor parity bitmasks fail-closed.
#[must_use]
pub const fn evaluate_vendor_parity(
    passed_mask: u8,
    failed_mask: u8,
    hw_blocked_mask: u8,
) -> VendorParityDecision {
    let all = ALL_VENDORS_MASK;
    if (passed_mask & !all) != 0 || (failed_mask & !all) != 0 || (hw_blocked_mask & !all) != 0 {
        return VendorParityDecision::Rejected;
    }
    if failed_mask != 0 || (passed_mask & failed_mask) != 0 || (passed_mask & hw_blocked_mask) != 0
    {
        return VendorParityDecision::Rejected;
    }
    if passed_mask == all {
        return VendorParityDecision::AllVendorsVerified;
    }
    if (passed_mask | hw_blocked_mask) == all {
        return VendorParityDecision::PartialWithHardwareBlock;
    }
    VendorParityDecision::Incomplete
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_parity_distinguishes_all_blocked_incomplete_and_rejected() {
        assert_eq!(
            evaluate_vendor_parity(ALL_VENDORS_MASK, 0, 0),
            VendorParityDecision::AllVendorsVerified
        );
        assert_eq!(
            evaluate_vendor_parity(VENDOR_BIT_RADV | VENDOR_BIT_LAVAPIPE, 0, VENDOR_BIT_NVIDIA),
            VendorParityDecision::PartialWithHardwareBlock
        );
        assert_eq!(
            evaluate_vendor_parity(VENDOR_BIT_LAVAPIPE, 0, 0),
            VendorParityDecision::Incomplete
        );
        assert_eq!(
            evaluate_vendor_parity(VENDOR_BIT_RADV, VENDOR_BIT_NVIDIA, 0),
            VendorParityDecision::Rejected
        );
        assert_eq!(
            evaluate_vendor_parity(VENDOR_BIT_NVIDIA, 0, VENDOR_BIT_NVIDIA),
            VendorParityDecision::Rejected
        );
        assert_eq!(
            evaluate_vendor_parity(0x08, 0, 0),
            VendorParityDecision::Rejected
        );
    }
}
