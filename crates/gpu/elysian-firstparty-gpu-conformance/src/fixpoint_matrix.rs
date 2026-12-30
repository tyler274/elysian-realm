//! First-party GPU application release gate combining the 3-vendor parity
//! matrix (`RTX 4090`, `RADV`, `Lavapipe`), the 5-component self-hosting
//! fixpoint stack (`PhiLia093` + `Elysia` + `elysia-zfs` + `ElyMalloc` +
//! `ElyLD`), and zero-VRAM-leak enforcement (`DAB-1360`).

use crate::cross_vendor::{VendorParityDecision, evaluate_vendor_parity};

/// Required 5-component self-hosting stack bitmask (`0b11111`).
pub const FIXPOINT_STACK_MASK: u8 = 31;

/// Terminal release-readiness decision for first-party GPU applications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseGateDecision {
    /// All 3 vendors verified, fixpoint reproduced, zero VRAM leaked.
    ReleaseReady,
    /// Unverified vendors are strictly hardware-blocked, fixpoint reproduced,
    /// zero VRAM leaked, and zero vendor failures occurred.
    HardwareBlockedOnly,
    /// Missing fixpoint component, drift, VRAM leak, vendor failure, or invalid mask.
    Rejected,
}

/// Evaluates the combined first-party release gate fail-closed.
#[must_use]
pub const fn evaluate_firstparty_release_gate(
    passed_mask: u8,
    failed_mask: u8,
    hw_blocked_mask: u8,
    stack_mask: u8,
    stage2_eq_stage3: bool,
    vram_leaked_bytes: u64,
) -> ReleaseGateDecision {
    if stack_mask != FIXPOINT_STACK_MASK || !stage2_eq_stage3 || vram_leaked_bytes != 0 {
        return ReleaseGateDecision::Rejected;
    }
    match evaluate_vendor_parity(passed_mask, failed_mask, hw_blocked_mask) {
        VendorParityDecision::AllVendorsVerified => ReleaseGateDecision::ReleaseReady,
        VendorParityDecision::PartialWithHardwareBlock => ReleaseGateDecision::HardwareBlockedOnly,
        VendorParityDecision::Incomplete | VendorParityDecision::Rejected => {
            ReleaseGateDecision::Rejected
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_vendor::{
        ALL_VENDORS_MASK, VENDOR_BIT_LAVAPIPE, VENDOR_BIT_NVIDIA, VENDOR_BIT_RADV,
    };

    #[test]
    fn firstparty_release_gate_enforces_fixpoint_parity_and_zero_leaks() {
        assert_eq!(
            evaluate_firstparty_release_gate(ALL_VENDORS_MASK, 0, 0, FIXPOINT_STACK_MASK, true, 0),
            ReleaseGateDecision::ReleaseReady
        );
        assert_eq!(
            evaluate_firstparty_release_gate(
                VENDOR_BIT_RADV | VENDOR_BIT_LAVAPIPE,
                0,
                VENDOR_BIT_NVIDIA,
                FIXPOINT_STACK_MASK,
                true,
                0,
            ),
            ReleaseGateDecision::HardwareBlockedOnly
        );
        assert_eq!(
            evaluate_firstparty_release_gate(ALL_VENDORS_MASK, 0, 0, FIXPOINT_STACK_MASK, false, 0),
            ReleaseGateDecision::Rejected
        );
        assert_eq!(
            evaluate_firstparty_release_gate(ALL_VENDORS_MASK, 0, 0, FIXPOINT_STACK_MASK, true, 1),
            ReleaseGateDecision::Rejected
        );
        assert_eq!(
            evaluate_firstparty_release_gate(ALL_VENDORS_MASK, 0, 0, 15, true, 0),
            ReleaseGateDecision::Rejected
        );
    }
}
