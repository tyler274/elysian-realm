//! Zero-`kani::assume` bounded proof for `cross_vendor`.

use crate::cross_vendor::{ALL_VENDORS_MASK, VendorParityDecision, evaluate_vendor_parity};

#[kani::proof]
fn kani_vendor_parity_never_conflates_blocked_or_failed() {
    let p: u8 = kani::any();
    let f: u8 = kani::any();
    let b: u8 = kani::any();
    let d = evaluate_vendor_parity(p, f, b);
    if f != 0 {
        assert_eq!(d, VendorParityDecision::Rejected);
    }
    if d == VendorParityDecision::AllVendorsVerified {
        assert_eq!(p, ALL_VENDORS_MASK);
        assert_eq!(f, 0);
        assert_eq!(b, 0);
    }
}
