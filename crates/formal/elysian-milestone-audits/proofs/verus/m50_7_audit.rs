//! Standalone Verus proof suite for `M50.7` (`DAB-3420`): `elysian-m50-audit`.

use vstd::prelude::*;

verus! {

pub const M50_AUDIT_FAIL_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const M50_AUDIT_CHECKS_MASK: u64 = 0xFFFF_FFFFu64;
pub const PCI_BAR32_MAX: u64 = 0xFFFF_FFFFu64;

pub open spec fn spec_pack_m50_audit(failed: bool, checks: u32) -> u64 {
    let f = if failed { M50_AUDIT_FAIL_BIT } else { 0u64 };
    f | ((checks as u64) & M50_AUDIT_CHECKS_MASK)
}

pub open spec fn spec_bar32_end_valid(base: u64, size: u64) -> bool {
    size > 0 && base + size <= PCI_BAR32_MAX + 1
}

proof fn lemma_m50_audit_latch_roundtrip(failed: bool, checks: u32)
    ensures
        ((spec_pack_m50_audit(failed, checks) & M50_AUDIT_FAIL_BIT) != 0u64) == failed,
        (spec_pack_m50_audit(failed, checks) & M50_AUDIT_CHECKS_MASK) == (checks as u64),
{
    assert(((spec_pack_m50_audit(failed, checks) & 0x8000_0000_0000_0000u64) != 0u64) == failed)
        by (bit_vector);
    assert((spec_pack_m50_audit(failed, checks) & 0xFFFF_FFFFu64) == (checks as u64))
        by (bit_vector);
}

proof fn lemma_m50_audit_fail_absorbs(word: u64)
    ensures
        ((word | M50_AUDIT_FAIL_BIT) & M50_AUDIT_FAIL_BIT) != 0u64,
{
    assert(((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64)
        by (bit_vector);
}

proof fn lemma_bar32_rejects_oversized_zero_base()
    ensures
        !spec_bar32_end_valid(0u64, 0x2_0000_0000u64),
        spec_bar32_end_valid(0x1000u64, 0x1000u64),
        !spec_bar32_end_valid(0u64, 0u64),
{
}

} // verus!

fn main() {}
