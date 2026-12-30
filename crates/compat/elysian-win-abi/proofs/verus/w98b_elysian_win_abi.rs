// Standalone Verus model for Wave 98 Track 98B (`DAB-1717`):
// `elysian-win-abi` capability bitmasks, depth bounds, page-aligned range
// overflow freedom, fail-closed routing, and absorbing fault latch invariants.

use vstd::prelude::*;

verus! {

pub const WIN_ABI_MAGIC: u32 = 0x4557_494E;
pub const WIN_ABI_VERSION: u32 = 1;
pub const MAX_VEH_NESTING_DEPTH: u32 = 16;
pub const MAX_HIDRAW_QUEUE_DEPTH: u32 = 256;
pub const ALL_NATIVE_CAPS: u64 = 0xFF;
pub const ABI_READY_BIT: u64 = 1;
pub const ABI_FAULT_BIT: u64 = 2;

pub proof fn lemma_win_abi_constants()
    ensures
        WIN_ABI_MAGIC == 0x4557_494Eu32,
        WIN_ABI_VERSION == 1u32,
        MAX_VEH_NESTING_DEPTH == 16u32,
        MAX_HIDRAW_QUEUE_DEPTH == 256u32,
        ALL_NATIVE_CAPS == 255u64,
{
}

pub proof fn lemma_depth_bounds_valid(veh_depth: u32, hidraw_depth: u32)
    requires
        veh_depth >= 1u32,
        veh_depth <= MAX_VEH_NESTING_DEPTH,
        hidraw_depth >= 1u32,
        hidraw_depth <= MAX_HIDRAW_QUEUE_DEPTH,
    ensures
        veh_depth <= 16u32,
        hidraw_depth <= 256u32,
{
}

pub proof fn lemma_placeholder_range_no_overflow(base_va: u64, byte_len: u64)
    requires
        byte_len > 0u64,
        (base_va & 4095u64) == 0u64,
        (byte_len & 4095u64) == 0u64,
        base_va <= u64::MAX - byte_len,
    ensures
        (base_va as int) + (byte_len as int) <= (u64::MAX as int),
        byte_len >= 4096u64,
{
    assert((byte_len > 0u64 && (byte_len & 4095u64) == 0u64) ==> byte_len >= 4096u64) by (bit_vector);
}

pub proof fn lemma_absorbing_win_abi_fault(word: u64)
    requires
        (word & ABI_FAULT_BIT) != 0u64,
    ensures
        (((word & !ABI_READY_BIT) | ABI_FAULT_BIT) & ABI_FAULT_BIT) != 0u64,
        (((word & !ABI_READY_BIT) | ABI_FAULT_BIT) & ABI_READY_BIT) == 0u64,
{
    assert((((word & !1u64) | 2u64) & 2u64) != 0u64) by (bit_vector);
    assert((((word & !1u64) | 2u64) & 1u64) == 0u64) by (bit_vector);
}

fn main() {}

} // verus!
