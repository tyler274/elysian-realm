//! Zero-`kani::assume` bounded proofs for `fixpoint_matrix`.

use crate::cross_vendor::ALL_VENDORS_MASK;
use crate::fixpoint_matrix::{
    FIXPOINT_STACK_MASK, ReleaseGateDecision, evaluate_firstparty_release_gate,
};

#[kani::proof]
fn kani_release_gate_never_passes_on_drift_leak_or_missing_stack() {
    let passed: u8 = kani::any();
    let failed: u8 = kani::any();
    let blocked: u8 = kani::any();
    let stack: u8 = kani::any();
    let eq: bool = kani::any();
    let leak: u64 = kani::any();

    let d = evaluate_firstparty_release_gate(passed, failed, blocked, stack, eq, leak);
    match d {
        ReleaseGateDecision::ReleaseReady => {
            assert_eq!(stack, FIXPOINT_STACK_MASK);
            assert!(eq);
            assert_eq!(leak, 0);
            assert_eq!(passed, ALL_VENDORS_MASK);
            assert_eq!(failed, 0);
            assert_eq!(blocked, 0);
        }
        ReleaseGateDecision::HardwareBlockedOnly => {
            assert_eq!(stack, FIXPOINT_STACK_MASK);
            assert!(eq);
            assert_eq!(leak, 0);
            assert_eq!(failed, 0);
            assert_eq!(passed | blocked, ALL_VENDORS_MASK);
            assert_eq!(passed & blocked, 0);
        }
        ReleaseGateDecision::Rejected => {}
    }
}
