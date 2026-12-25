// Verus proofs for ONNX Runtime CUDAExecutionProvider conformance invariants (DAB-1084, DAB-1081).
// Run directly via scripts/run-verus.sh formal/verus/onnx_cuda_conformance_invariants.rs.

use vstd::prelude::*;

verus! {

pub spec const ORT_OPERATOR_COUNT: int = 10;
pub spec const ORT_MIN_OPSET: int = 13;
pub spec const ORT_LEDGER_BITS: u64 = 15u64;
pub spec const ORT_LEDGER_MAX: u64 = 32767u64;
pub spec const ORT_LEDGER_FINALIZED_SHIFT: u64 = 63u64;

pub open spec fn lane_shift(lane: u8) -> u64 {
    if lane == 0u8 {
        0u64
    } else if lane == 1u8 {
        ORT_LEDGER_BITS
    } else if lane == 2u8 {
        30u64
    } else {
        45u64
    }
}

pub open spec fn lane_get(raw: u64, lane: u8) -> u64 {
    (raw >> lane_shift(lane)) & ORT_LEDGER_MAX
}

pub open spec fn is_finalized(raw: u64) -> bool {
    (raw & (1u64 << ORT_LEDGER_FINALIZED_SHIFT)) != 0u64
}

pub open spec fn can_record(raw: u64, lane: u8) -> bool {
    !is_finalized(raw) && lane < 4u8 && lane_get(raw, lane) < ORT_LEDGER_MAX
}

pub open spec fn opset_valid(opset: int) -> bool {
    opset >= ORT_MIN_OPSET
}

pub proof fn lemma_ort_constants_consistent()
    ensures
        ORT_OPERATOR_COUNT == 10,
        ORT_MIN_OPSET == 13,
        ORT_LEDGER_BITS * 4 <= ORT_LEDGER_FINALIZED_SHIFT,
        ORT_LEDGER_MAX == (1u64 << ORT_LEDGER_BITS) - 1u64,
{
    assert((1u64 << 15u64) - 1u64 == 32767u64) by (bit_vector);
}

pub proof fn lemma_opset_lower_bound(opset: int)
    requires
        opset_valid(opset),
    ensures
        opset >= 13,
{
}

pub proof fn lemma_ort_lanes_disjoint()
    ensures
        lane_shift(0u8) + ORT_LEDGER_BITS <= lane_shift(1u8),
        lane_shift(1u8) + ORT_LEDGER_BITS <= lane_shift(2u8),
        lane_shift(2u8) + ORT_LEDGER_BITS <= lane_shift(3u8),
        lane_shift(3u8) + ORT_LEDGER_BITS <= ORT_LEDGER_FINALIZED_SHIFT,
{
}

pub proof fn lemma_finalized_absorbing(raw: u64, lane: u8)
    requires
        is_finalized(raw),
    ensures
        !can_record(raw, lane),
{
}

pub proof fn lemma_ort_step_stays_in_lane(raw: u64, lane: u8)
    requires
        can_record(raw, lane),
    ensures
        !is_finalized(add(raw, 1u64 << lane_shift(lane))),
        lane_get(add(raw, 1u64 << lane_shift(lane)), lane) == lane_get(raw, lane) + 1u64,
{
    if lane == 0u8 {
        assert(
            ((raw & (1u64 << 63u64)) == 0u64 && ((raw >> 0u64) & 32767u64) < 32767u64)
            ==> (
                ((add(raw, 1u64 << 0u64) & (1u64 << 63u64)) == 0u64)
                && ((add(raw, 1u64 << 0u64) >> 0u64) & 32767u64) == ((raw >> 0u64) & 32767u64) + 1u64
            )
        ) by (bit_vector);
    } else if lane == 1u8 {
        assert(
            ((raw & (1u64 << 63u64)) == 0u64 && ((raw >> 15u64) & 32767u64) < 32767u64)
            ==> (
                ((add(raw, 1u64 << 15u64) & (1u64 << 63u64)) == 0u64)
                && ((add(raw, 1u64 << 15u64) >> 15u64) & 32767u64) == ((raw >> 15u64) & 32767u64) + 1u64
            )
        ) by (bit_vector);
    } else if lane == 2u8 {
        assert(
            ((raw & (1u64 << 63u64)) == 0u64 && ((raw >> 30u64) & 32767u64) < 32767u64)
            ==> (
                ((add(raw, 1u64 << 30u64) & (1u64 << 63u64)) == 0u64)
                && ((add(raw, 1u64 << 30u64) >> 30u64) & 32767u64) == ((raw >> 30u64) & 32767u64) + 1u64
            )
        ) by (bit_vector);
    } else {
        assert(
            ((raw & (1u64 << 63u64)) == 0u64 && ((raw >> 45u64) & 32767u64) < 32767u64)
            ==> (
                ((add(raw, 1u64 << 45u64) & (1u64 << 63u64)) == 0u64)
                && ((add(raw, 1u64 << 45u64) >> 45u64) & 32767u64) == ((raw >> 45u64) & 32767u64) + 1u64
            )
        ) by (bit_vector);
    }
}

} // verus!

fn main() {}
