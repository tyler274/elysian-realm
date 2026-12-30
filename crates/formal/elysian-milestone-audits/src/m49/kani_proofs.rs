//! Unconstrained (assume-free) Kani harnesses for `elysian-m49-audit`.

use crate::m49::{
    AUDIT_CHECKS_MASK, fat_slice_pair_disjoint, is_linux_syscall_err, pack_audit_state,
    unpack_audit_state,
};

#[kani::proof]
fn kani_linux_syscall_err_range_exact() {
    let raw: isize = kani::any();
    assert_eq!(is_linux_syscall_err(raw), (-4095..=-1).contains(&raw));
}

#[kani::proof]
fn kani_audit_latch_roundtrip() {
    let failed: bool = kani::any();
    let checks_raw: u32 = kani::any();
    let checks = checks_raw & (AUDIT_CHECKS_MASK as u32);
    let word = pack_audit_state(failed, checks);
    let (f2, c2) = unpack_audit_state(word);
    assert_eq!(f2, failed);
    assert_eq!(c2, checks);
}

#[kani::proof]
fn kani_fat_slice_disjoint_symmetric() {
    let off_a: usize = kani::any();
    let sz_a: usize = kani::any();
    let off_b: usize = kani::any();
    let sz_b: usize = kani::any();
    assert_eq!(
        fat_slice_pair_disjoint(off_a, sz_a, off_b, sz_b),
        fat_slice_pair_disjoint(off_b, sz_b, off_a, sz_a)
    );
}
