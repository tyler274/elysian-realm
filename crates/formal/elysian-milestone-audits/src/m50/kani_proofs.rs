//! Unconstrained (assume-free) Kani harnesses for `elysian-m50-audit`.

use crate::m50::{
    M50_AUDIT_CHECKS_MASK, bar32_end_valid, gop_dims_valid, pack_m50_audit_state,
    unpack_m50_audit_state,
};

#[kani::proof]
fn kani_m50_audit_latch_roundtrip() {
    let failed: bool = kani::any();
    let checks_raw: u32 = kani::any();
    let checks = checks_raw & (M50_AUDIT_CHECKS_MASK as u32);
    let word = pack_m50_audit_state(failed, checks);
    let (f2, c2) = unpack_m50_audit_state(word);
    assert_eq!(f2, failed);
    assert_eq!(c2, checks);
}

#[kani::proof]
fn kani_bar32_zero_size_rejected() {
    let base: u64 = kani::any();
    assert!(!bar32_end_valid(base, 0));
}

#[kani::proof]
fn kani_gop_zero_dims_rejected() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let bpp: u32 = kani::any();
    if w == 0 || h == 0 || bpp == 0 {
        assert!(!gop_dims_valid(w, h, bpp));
    }
}
