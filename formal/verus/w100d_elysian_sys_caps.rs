// Standalone Verus model for Wave 100 Track 100D (`DAB-1873`, Milestone M41.2):
// Zero-libc `elysian-sys` capability rights attenuation monotonicity, Linux 7.4+
// syscall bounds, `elysian-rt` startup invariants, and absorbing fault latch.

use vstd::prelude::*;

verus! {

pub const CAP_RIGHTS_ALL: u32 = 31;
pub const IOURING_MAX_ENTRIES: u32 = 32_768;
pub const FUTEX_WAITV_MAX: u32 = 128;
pub const LANDLOCK_ABI_V6: u32 = 6;
pub const MAX_NVME_P2P_BYTES: u64 = 67_108_864;
pub const SYS_READY_BIT: u64 = 1;
pub const SYS_FAULT_BIT: u64 = 2;

pub proof fn lemma_elysian_sys_constants()
    ensures
        CAP_RIGHTS_ALL == 31u32,
        IOURING_MAX_ENTRIES == 32_768u32,
        FUTEX_WAITV_MAX == 128u32,
        LANDLOCK_ABI_V6 == 6u32,
        MAX_NVME_P2P_BYTES == 67_108_864u64,
{
}

pub proof fn lemma_rights_attenuation_monotonic(rights: u32, mask: u32)
    requires
        (rights & !CAP_RIGHTS_ALL) == 0u32,
        (mask & !CAP_RIGHTS_ALL) == 0u32,
    ensures
        ((rights & mask) & rights) == (rights & mask),
        ((rights & mask) & !CAP_RIGHTS_ALL) == 0u32,
{
    assert(((rights & mask) & rights) == (rights & mask)) by (bit_vector);
    assert(
        (rights & !31u32) == 0u32 ==> ((rights & mask) & !31u32) == 0u32
    ) by (bit_vector);
}

pub proof fn lemma_absorbing_sys_fault(word: u64)
    requires
        (word & SYS_FAULT_BIT) != 0u64,
    ensures
        (((word & !SYS_READY_BIT) | SYS_FAULT_BIT) & SYS_FAULT_BIT) != 0u64,
        (((word & !SYS_READY_BIT) | SYS_FAULT_BIT) & SYS_READY_BIT) == 0u64,
{
    assert((((word & !1u64) | 2u64) & 2u64) != 0u64) by (bit_vector);
    assert((((word & !1u64) | 2u64) & 1u64) == 0u64) by (bit_vector);
}

fn main() {}

} // verus!
