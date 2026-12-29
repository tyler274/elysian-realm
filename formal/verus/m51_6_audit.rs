//! Standalone Verus proof suite for `M51.6` (`DAB-3444`): `elysian-m51-audit`.

use vstd::prelude::*;

verus! {

pub const M51_AUDIT_FAIL_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const M51_AUDIT_CHECKS_MASK: u64 = 0xFFFF_FFFFu64;
pub const RISCV64_PAGE_ALIGN_MASK: u64 = 0xFFFu64;

pub open spec fn spec_pack_m51_audit(failed: bool, checks: u32) -> u64 {
    let f = if failed { M51_AUDIT_FAIL_BIT } else { 0u64 };
    f | ((checks as u64) & M51_AUDIT_CHECKS_MASK)
}

pub open spec fn spec_pa_page_aligned(pa: u64) -> bool {
    (pa & RISCV64_PAGE_ALIGN_MASK) == 0u64
}

pub open spec fn spec_mem_map_ptr_consistent(phys: u64, count: u32) -> bool {
    count == 0u32 || (phys != 0u64 && (phys & 7u64) == 0u64)
}

pub open spec fn spec_align_reloc_in_bounds(
    offset: u64,
    addend: i64,
    removed: u64,
    section_len: u64,
) -> bool {
    if addend < 0i64 || offset > section_len {
        false
    } else {
        let add = addend as u64;
        let pad: int = if add > removed { (add as int) - (removed as int) } else { 0int };
        (offset as int) + pad <= (section_len as int)
    }
}

proof fn lemma_m51_audit_latch_roundtrip(failed: bool, checks: u32)
    ensures
        ((spec_pack_m51_audit(failed, checks) & M51_AUDIT_FAIL_BIT) != 0u64) == failed,
        (spec_pack_m51_audit(failed, checks) & M51_AUDIT_CHECKS_MASK) == (checks as u64),
{
    assert(((spec_pack_m51_audit(failed, checks) & 0x8000_0000_0000_0000u64) != 0u64) == failed)
        by (bit_vector);
    assert((spec_pack_m51_audit(failed, checks) & 0xFFFF_FFFFu64) == (checks as u64))
        by (bit_vector);
}

proof fn lemma_m51_audit_fail_absorbs(word: u64)
    ensures
        ((word | M51_AUDIT_FAIL_BIT) & M51_AUDIT_FAIL_BIT) != 0u64,
{
    assert(((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64)
        by (bit_vector);
}

proof fn lemma_align_reloc_rejects_negative_and_oob(
    offset: u64,
    addend: i64,
    removed: u64,
    section_len: u64,
)
    ensures
        addend < 0i64 ==> !spec_align_reloc_in_bounds(offset, addend, removed, section_len),
        offset > section_len ==> !spec_align_reloc_in_bounds(offset, addend, removed, section_len),
{
}

proof fn lemma_mem_map_ptr_and_pa_checks()
    ensures
        spec_pa_page_aligned(0x8020_0000u64),
        !spec_pa_page_aligned(0x8020_0001u64),
        !spec_mem_map_ptr_consistent(0u64, 1u32),
        !spec_mem_map_ptr_consistent(0x8000_0004u64, 1u32),
        spec_mem_map_ptr_consistent(0u64, 0u32),
{
    assert((0x8020_0000u64 & 0xFFFu64) == 0u64) by (bit_vector);
    assert((0x8020_0001u64 & 0xFFFu64) != 0u64) by (bit_vector);
    assert((0x8000_0004u64 & 7u64) != 0u64) by (bit_vector);
}

} // verus!

fn main() {}
