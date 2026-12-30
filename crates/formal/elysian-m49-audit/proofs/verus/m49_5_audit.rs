//! Standalone Verus proof suite for `M49.5` (`DAB-3412`): `elysian-m49-audit`.

use vstd::prelude::*;

verus! {

pub const LINUX_ERRNO_MIN: isize = -4095;
pub const LINUX_ERRNO_MAX: isize = -1;
pub const AUDIT_FAIL_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const AUDIT_CHECKS_MASK: u64 = 0xFFFF_FFFFu64;

pub open spec fn spec_is_linux_err(raw: isize) -> bool {
    raw >= LINUX_ERRNO_MIN && raw <= LINUX_ERRNO_MAX
}

pub open spec fn spec_pack_audit(failed: bool, checks: u32) -> u64 {
    let f = if failed { AUDIT_FAIL_BIT } else { 0u64 };
    f | ((checks as u64) & AUDIT_CHECKS_MASK)
}

proof fn lemma_linux_errno_bounds()
    ensures
        spec_is_linux_err(-1isize),
        spec_is_linux_err(-4095isize),
        !spec_is_linux_err(0isize),
        !spec_is_linux_err(-4096isize),
{
}

proof fn lemma_audit_latch_roundtrip(failed: bool, checks: u32)
    ensures
        ((spec_pack_audit(failed, checks) & AUDIT_FAIL_BIT) != 0u64) == failed,
        (spec_pack_audit(failed, checks) & AUDIT_CHECKS_MASK) == (checks as u64),
{
    assert(((spec_pack_audit(failed, checks) & 0x8000_0000_0000_0000u64) != 0u64) == failed)
        by (bit_vector);
    assert((spec_pack_audit(failed, checks) & 0xFFFF_FFFFu64) == (checks as u64))
        by (bit_vector);
}

proof fn lemma_audit_fail_absorbs(word: u64)
    ensures
        ((word | AUDIT_FAIL_BIT) & AUDIT_FAIL_BIT) != 0u64,
{
    assert(((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64)
        by (bit_vector);
}

proof fn lemma_fat_disjoint_symmetric(off_a: nat, sz_a: nat, off_b: nat, sz_b: nat)
    ensures
        (off_a + sz_a <= off_b || off_b + sz_b <= off_a)
            == (off_b + sz_b <= off_a || off_a + sz_a <= off_b),
{
}

} // verus!

fn main() {}
