//! Zero-assume Kani proofs for `elysian-nested-overhead-bench`.

use crate::stats::{
    GateDisposition, MAX_OVERHEAD_BPS, PARITY_BPS, is_closed_by_nested_lab, overhead_bps,
};

#[kani::proof]
fn kani_overhead_bps_bounds_and_edges() {
    let host: u64 = kani::any();
    let guest: u64 = kani::any();
    assert!(overhead_bps(host & 0xFFFF, guest & 0xFFFF) <= MAX_OVERHEAD_BPS);
    assert_eq!(overhead_bps(0, guest), 0);
    let huge = (u64::MAX / PARITY_BPS) + 1;
    assert_eq!(overhead_bps(huge, huge), PARITY_BPS);
    assert_eq!(overhead_bps(1, u64::MAX), MAX_OVERHEAD_BPS);
}

#[kani::proof]
fn kani_bare_metal_gate_never_closed_by_nested_lab() {
    assert!(!is_closed_by_nested_lab(GateDisposition::BareMetalOnly));
    assert!(is_closed_by_nested_lab(GateDisposition::NestedLabValidated));
}
