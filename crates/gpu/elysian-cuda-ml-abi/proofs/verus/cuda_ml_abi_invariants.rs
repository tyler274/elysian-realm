// Verus proofs for pure-Rust C-ABI boundary invariants (DAB-1108, DAB-1081).
// Run directly via scripts/run-verus.sh formal/verus/cuda_ml_abi_invariants.rs.

use vstd::prelude::*;

verus! {

pub spec const ABI_LIBRARY_COUNT: int = 8;
pub spec const MAX_ABI_ELEMENTS: int = 16777216;
pub spec const MAX_ABI_PTR_BYTES: int = 134217728;
pub spec const ABI_LEDGER_BITS: u64 = 20u64;
pub spec const ABI_LEDGER_MAX: u64 = 1048575u64;
pub spec const ABI_FINALIZED_SHIFT: u64 = 63u64;

pub open spec fn ptr_range_valid(
    addr: nat,
    len: nat,
    elem_size: nat,
    elem_align: nat,
) -> bool {
    addr > 0
        && elem_size > 0
        && elem_align > 0
        && (addr % elem_align) == 0
        && len <= MAX_ABI_ELEMENTS
        && len * elem_size <= MAX_ABI_PTR_BYTES
}

pub open spec fn lane_shift(lane: u8) -> u64 {
    if lane == 0u8 {
        0u64
    } else if lane == 1u8 {
        ABI_LEDGER_BITS
    } else {
        40u64
    }
}

pub open spec fn lane_get(raw: u64, lane: u8) -> u64 {
    (raw >> lane_shift(lane)) & ABI_LEDGER_MAX
}

pub open spec fn is_finalized(raw: u64) -> bool {
    (raw & (1u64 << ABI_FINALIZED_SHIFT)) != 0u64
}

pub open spec fn can_record(raw: u64, lane: u8) -> bool {
    !is_finalized(raw) && lane < 3u8 && lane_get(raw, lane) < ABI_LEDGER_MAX
}

pub proof fn lemma_abi_constants_consistent()
    ensures
        ABI_LIBRARY_COUNT == 8,
        MAX_ABI_ELEMENTS > 0,
        MAX_ABI_PTR_BYTES == MAX_ABI_ELEMENTS * 8,
        ABI_LEDGER_BITS * 3 <= ABI_FINALIZED_SHIFT,
        ABI_LEDGER_MAX == (1u64 << ABI_LEDGER_BITS) - 1u64,
{
    assert((1u64 << 20u64) - 1u64 == 1048575u64) by (bit_vector);
}

pub proof fn lemma_null_pointer_always_rejected(len: nat, elem_size: nat, elem_align: nat)
    ensures
        !ptr_range_valid(0, len, elem_size, elem_align),
{
}

pub proof fn lemma_valid_ptr_range_bounded(addr: nat, len: nat, elem_size: nat, elem_align: nat)
    requires
        ptr_range_valid(addr, len, elem_size, elem_align),
    ensures
        addr >= 1,
        len * elem_size <= MAX_ABI_PTR_BYTES,
{
}

pub proof fn lemma_abi_ledger_lanes_disjoint()
    ensures
        lane_shift(0u8) + ABI_LEDGER_BITS <= lane_shift(1u8),
        lane_shift(1u8) + ABI_LEDGER_BITS <= lane_shift(2u8),
        lane_shift(2u8) + ABI_LEDGER_BITS <= ABI_FINALIZED_SHIFT,
{
}

pub proof fn lemma_finalized_absorbing(raw: u64, lane: u8)
    requires
        is_finalized(raw),
    ensures
        !can_record(raw, lane),
{
}

pub proof fn lemma_abi_step_stays_in_lane(raw: u64, lane: u8)
    requires
        can_record(raw, lane),
    ensures
        !is_finalized(add(raw, 1u64 << lane_shift(lane))),
        lane_get(add(raw, 1u64 << lane_shift(lane)), lane) == lane_get(raw, lane) + 1u64,
{
    if lane == 0u8 {
        assert(
            ((raw & (1u64 << 63u64)) == 0u64 && ((raw >> 0u64) & 1048575u64) < 1048575u64)
            ==> (
                ((add(raw, 1u64 << 0u64) & (1u64 << 63u64)) == 0u64)
                && ((add(raw, 1u64 << 0u64) >> 0u64) & 1048575u64) == ((raw >> 0u64) & 1048575u64) + 1u64
            )
        ) by (bit_vector);
    } else if lane == 1u8 {
        assert(
            ((raw & (1u64 << 63u64)) == 0u64 && ((raw >> 20u64) & 1048575u64) < 1048575u64)
            ==> (
                ((add(raw, 1u64 << 20u64) & (1u64 << 63u64)) == 0u64)
                && ((add(raw, 1u64 << 20u64) >> 20u64) & 1048575u64) == ((raw >> 20u64) & 1048575u64) + 1u64
            )
        ) by (bit_vector);
    } else {
        assert(
            ((raw & (1u64 << 63u64)) == 0u64 && ((raw >> 40u64) & 1048575u64) < 1048575u64)
            ==> (
                ((add(raw, 1u64 << 40u64) & (1u64 << 63u64)) == 0u64)
                && ((add(raw, 1u64 << 40u64) >> 40u64) & 1048575u64) == ((raw >> 40u64) & 1048575u64) + 1u64
            )
        ) by (bit_vector);
    }
}

} // verus!

fn main() {}
