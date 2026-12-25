// Verus proofs for Elysian CUDA ecosystem conformance invariants (DAB-1082, DAB-1081).
// Run directly via scripts/run-verus.sh formal/verus/cuda_ecosystem_invariants.rs.

use vstd::prelude::*;

verus! {

pub spec const BACKEND_COUNT: int = 6;
pub spec const CUDA_SAMPLE_CATEGORY_COUNT: int = 8;
pub spec const FIRST_PARTY_WORKLOAD_COUNT: int = 4;
pub spec const EXTERNAL_FRAMEWORK_COUNT: int = 2;
pub spec const MAX_REGISTRY_ENTRIES: int = 512;
pub spec const LEDGER_COUNTER_BITS: u64 = 15u64;
pub spec const LEDGER_COUNTER_MAX: u64 = 32767u64;
pub spec const LEDGER_FINALIZED_SHIFT: u64 = 63u64;

pub open spec fn status_rank_spec(status: u8) -> u8 {
    if status == 0u8 {
        0u8 // Fail
    } else if status == 1u8 {
        1u8 // Skipped
    } else if status == 2u8 {
        2u8 // Xfail
    } else {
        3u8 // Pass
    }
}

pub open spec fn transition_monotonic(baseline: u8, observed: u8) -> bool {
    status_rank_spec(observed) >= status_rank_spec(baseline)
}

pub open spec fn lane_shift(lane: u8) -> u64 {
    if lane == 0u8 {
        0u64
    } else if lane == 1u8 {
        LEDGER_COUNTER_BITS
    } else if lane == 2u8 {
        30u64
    } else {
        45u64
    }
}

pub open spec fn lane_get(raw: u64, lane: u8) -> u64 {
    (raw >> lane_shift(lane)) & LEDGER_COUNTER_MAX
}

pub open spec fn is_finalized(raw: u64) -> bool {
    (raw & (1u64 << LEDGER_FINALIZED_SHIFT)) != 0u64
}

pub open spec fn ledger_can_record(raw: u64, lane: u8) -> bool {
    !is_finalized(raw) && lane_get(raw, lane) < LEDGER_COUNTER_MAX
}

pub open spec fn scaled_within_tolerance(
    actual: nat,
    expected: nat,
    atol: nat,
    rtol_num: nat,
    rtol_den: nat,
) -> bool {
    let diff = if actual >= expected { actual - expected } else { expected - actual };
    rtol_den > 0 && diff * rtol_den <= atol * rtol_den + rtol_num * expected
}

pub proof fn lemma_catalog_counts_nonzero()
    ensures
        BACKEND_COUNT == 6,
        CUDA_SAMPLE_CATEGORY_COUNT == 8,
        FIRST_PARTY_WORKLOAD_COUNT == 4,
        EXTERNAL_FRAMEWORK_COUNT == 2,
        MAX_REGISTRY_ENTRIES > 0,
        LEDGER_COUNTER_BITS * 4 <= LEDGER_FINALIZED_SHIFT,
{
}

pub proof fn lemma_transition_reflexive(a: u8)
    ensures
        transition_monotonic(a, a),
{
}

pub proof fn lemma_transition_transitive(a: u8, b: u8, c: u8)
    requires
        transition_monotonic(a, b),
        transition_monotonic(b, c),
    ensures
        transition_monotonic(a, c),
{
}

pub proof fn lemma_transition_antisymmetric(a: u8, b: u8)
    requires
        transition_monotonic(a, b),
        transition_monotonic(b, a),
    ensures
        status_rank_spec(a) == status_rank_spec(b),
{
}

pub proof fn lemma_pass_never_regresses(observed: u8)
    requires
        transition_monotonic(3u8, observed),
    ensures
        status_rank_spec(observed) == 3u8,
{
}

pub proof fn lemma_xfail_never_becomes_fail_or_skipped(observed: u8)
    requires
        transition_monotonic(2u8, observed),
    ensures
        status_rank_spec(observed) >= 2u8,
{
}

pub proof fn lemma_ledger_lanes_disjoint()
    ensures
        lane_shift(0u8) + LEDGER_COUNTER_BITS <= lane_shift(1u8),
        lane_shift(1u8) + LEDGER_COUNTER_BITS <= lane_shift(2u8),
        lane_shift(2u8) + LEDGER_COUNTER_BITS <= lane_shift(3u8),
        lane_shift(3u8) + LEDGER_COUNTER_BITS <= LEDGER_FINALIZED_SHIFT,
        LEDGER_COUNTER_MAX == (1u64 << LEDGER_COUNTER_BITS) - 1u64,
{
    assert((1u64 << 15u64) - 1u64 == 32767u64) by (bit_vector);
}

pub proof fn lemma_ledger_finalized_absorbing(raw: u64, lane: u8)
    requires
        is_finalized(raw),
    ensures
        !ledger_can_record(raw, lane),
{
}

pub proof fn lemma_ledger_step_stays_in_lane(raw: u64, lane: u8)
    requires
        lane < 4u8,
        ledger_can_record(raw, lane),
    ensures
        lane_get(raw, lane) + 1u64 <= LEDGER_COUNTER_MAX,
        !is_finalized((raw + (1u64 << lane_shift(lane))) as u64),
        lane_get((raw + (1u64 << lane_shift(lane))) as u64, lane) == lane_get(raw, lane) + 1u64,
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

pub proof fn lemma_scaled_tolerance_reflexive(
    expected: nat,
    atol: nat,
    rtol_num: nat,
    rtol_den: nat,
)
    requires
        rtol_den > 0,
    ensures
        scaled_within_tolerance(expected, expected, atol, rtol_num, rtol_den),
{
}

pub proof fn lemma_scaled_tolerance_monotone_atol(
    actual: nat,
    expected: nat,
    atol: nat,
    delta: nat,
    rtol_num: nat,
    rtol_den: nat,
)
    requires
        scaled_within_tolerance(actual, expected, atol, rtol_num, rtol_den),
    ensures
        scaled_within_tolerance(actual, expected, atol + delta, rtol_num, rtol_den),
{
    assert((atol + delta) * rtol_den == atol * rtol_den + delta * rtol_den) by (nonlinear_arith);
}

pub proof fn lemma_scaled_tolerance_rejects_zero_den(
    actual: nat,
    expected: nat,
    atol: nat,
    rtol_num: nat,
)
    ensures
        !scaled_within_tolerance(actual, expected, atol, rtol_num, 0),
{
}

} // verus!

fn main() {}
