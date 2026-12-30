//! Unconstrained (assume-free) Kani harnesses for `elysian-m51-audit`.

use crate::m51::{
    M51_AUDIT_CHECKS_MASK, align_reloc_in_bounds, mem_map_ptr_consistent, pa_is_page_aligned,
    pack_m51_audit_state, unpack_m51_audit_state,
};

#[kani::proof]
fn kani_m51_audit_latch_roundtrip() {
    let failed: bool = kani::any();
    let checks_raw: u32 = kani::any();
    let checks = checks_raw & (M51_AUDIT_CHECKS_MASK as u32);
    let word = pack_m51_audit_state(failed, checks);
    let (f2, c2) = unpack_m51_audit_state(word);
    assert_eq!(f2, failed);
    assert_eq!(c2, checks);
}

#[kani::proof]
fn kani_align_reloc_rejects_negative_and_oob() {
    let offset: u64 = kani::any();
    let addend: i64 = kani::any();
    let removed: u64 = kani::any();
    let section_len: u64 = kani::any();
    let ok = align_reloc_in_bounds(offset, addend, removed, section_len);
    if addend < 0 || offset > section_len {
        assert!(!ok);
    }
}

#[kani::proof]
fn kani_mem_map_ptr_and_pa_alignment() {
    let phys: u64 = kani::any();
    let count: u32 = kani::any();
    if count > 0 && (phys == 0 || (phys & 7) != 0) {
        assert!(!mem_map_ptr_consistent(phys, count));
    }
    let pa: u64 = kani::any();
    if (pa & 0xFFF) != 0 {
        assert!(!pa_is_page_aligned(pa));
    }
}
