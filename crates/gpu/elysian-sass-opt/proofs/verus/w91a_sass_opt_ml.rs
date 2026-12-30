use vstd::prelude::*;

verus! {

pub const MAX_OPT_INSTRS: usize = 16_384;
pub const WARP_REDUCE_WIDTH: usize = 32;
pub const WARP_REDUCE_STEP_COUNT: usize = 5;
pub const OPT_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const OPT_COUNT_MASK: u64 = 0xFFFF_FFFF;
pub const NCCL_MAX_RANKS: usize = 64;
pub const NCCL_MAX_ELEMENTS: usize = 1_048_576;

pub open spec fn spec_strip_dead_barriers_mask(written: u8, waited: u8) -> u8 {
    (written & waited) & 0x3fu8
}

pub open spec fn spec_pack_opt_latch(faulted: bool, count: u32) -> u64 {
    (if faulted { OPT_FAULT_BIT } else { 0u64 }) | (count as u64)
}

pub open spec fn spec_validate_nccl_bounds(num_ranks: usize, count: usize, root: usize) -> bool {
    num_ranks > 0usize
        && num_ranks <= NCCL_MAX_RANKS
        && count > 0usize
        && count <= NCCL_MAX_ELEMENTS
        && root < num_ranks
}

pub proof fn lemma_dead_barrier_mask_subset_and_idempotent(written: u8, waited: u8)
    ensures
        (spec_strip_dead_barriers_mask(written, waited) & !0x3fu8) == 0u8,
        (spec_strip_dead_barriers_mask(written, waited) & !written) == 0u8,
        (spec_strip_dead_barriers_mask(written, waited) & !waited) == 0u8,
        spec_strip_dead_barriers_mask(spec_strip_dead_barriers_mask(written, waited), waited)
            == spec_strip_dead_barriers_mask(written, waited),
{
    assert((((written & waited) & 0x3fu8) & !0x3fu8) == 0u8) by (bit_vector);
    assert((((written & waited) & 0x3fu8) & !written) == 0u8) by (bit_vector);
    assert((((written & waited) & 0x3fu8) & !waited) == 0u8) by (bit_vector);
    assert((((((written & waited) & 0x3fu8) & waited) & 0x3fu8)) == ((written & waited) & 0x3fu8)) by (bit_vector);
}

pub proof fn lemma_pred_pair_complement(pred: bool, a: i32, b: i32)
    ensures
        (if pred { a } else { b }) == (if !pred { b } else { a }),
        (if pred { a } else { a }) == a,
{
}

pub proof fn lemma_opt_latch_roundtrip_and_absorbing(faulted: bool, count: u32)
    ensures
        ((spec_pack_opt_latch(faulted, count) & OPT_FAULT_BIT) != 0u64) == faulted,
        (spec_pack_opt_latch(faulted, count) & OPT_COUNT_MASK) == (count as u64),
        faulted ==> (((spec_pack_opt_latch(true, count) | OPT_FAULT_BIT) & OPT_FAULT_BIT) != 0u64),
{
    let flag: u64 = if faulted { OPT_FAULT_BIT } else { 0u64 };
    assert((((flag | (count as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (flag != 0u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (count as u64) <= 0xFFFF_FFFFu64;
    assert(((flag | (count as u64)) & 0xFFFF_FFFFu64) == (count as u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (count as u64) <= 0xFFFF_FFFFu64;
    assert((((0x8000_0000_0000_0000u64 | (count as u64)) | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn lemma_nccl_bounds_fail_closed(num_ranks: usize, count: usize, root: usize)
    ensures
        (num_ranks == 0usize || num_ranks > NCCL_MAX_RANKS) ==> !spec_validate_nccl_bounds(num_ranks, count, root),
        (count == 0usize || count > NCCL_MAX_ELEMENTS) ==> !spec_validate_nccl_bounds(num_ranks, count, root),
        (root >= num_ranks) ==> !spec_validate_nccl_bounds(num_ranks, count, root),
{
}

pub proof fn lemma_warp_reduce_constants()
    ensures
        WARP_REDUCE_WIDTH == 32usize,
        WARP_REDUCE_STEP_COUNT == 5usize,
        MAX_OPT_INSTRS > 0usize,
{
}

} // verus!

fn main() {}
