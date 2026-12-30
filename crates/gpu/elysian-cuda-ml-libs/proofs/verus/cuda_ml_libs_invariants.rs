// Verus proofs for clean-room CUDA math/ML library contracts (DAB-1083, DAB-1081).
// Run directly via scripts/run-verus.sh formal/verus/cuda_ml_libs_invariants.rs.

use vstd::prelude::*;

verus! {

pub spec const ML_LIBRARY_COUNT: int = 8;
pub spec const DEFAULT_CUDA_ML_API_VERSION: int = 13050;
pub spec const MAX_GEMM_DIM: int = 16384;
pub spec const MAX_NVRTC_SOURCE_BYTES: int = 1048576;
pub spec const LEDGER_COUNTER_BITS: u64 = 20u64;
pub spec const LEDGER_COUNTER_MAX: u64 = 1048575u64;
pub spec const LEDGER_FINALIZED_SHIFT: u64 = 63u64;

pub open spec fn gemm_dims_valid(m: int, n: int, k: int, batch: int) -> bool {
    m > 0 && n > 0 && k > 0
        && m <= MAX_GEMM_DIM
        && n <= MAX_GEMM_DIM
        && k <= MAX_GEMM_DIM
        && batch > 0
}

pub open spec fn nvrtc_opts_valid(src_len: int, major: int, minor: int) -> bool {
    src_len > 0 && src_len <= MAX_NVRTC_SOURCE_BYTES && major == 1 && minor >= 3 && minor <= 6
}

pub open spec fn lane_shift(lane: u8) -> u64 {
    if lane == 0u8 {
        0u64
    } else if lane == 1u8 {
        LEDGER_COUNTER_BITS
    } else {
        40u64
    }
}

pub open spec fn lane_get(raw: u64, lane: u8) -> u64 {
    (raw >> lane_shift(lane)) & LEDGER_COUNTER_MAX
}

pub open spec fn is_finalized(raw: u64) -> bool {
    (raw & (1u64 << LEDGER_FINALIZED_SHIFT)) != 0u64
}

pub open spec fn can_record(raw: u64, lane: u8) -> bool {
    !is_finalized(raw) && lane < 3u8 && lane_get(raw, lane) < LEDGER_COUNTER_MAX
}

pub proof fn lemma_constants_well_formed()
    ensures
        ML_LIBRARY_COUNT == 8,
        DEFAULT_CUDA_ML_API_VERSION == 13050,
        MAX_GEMM_DIM > 0,
        MAX_NVRTC_SOURCE_BYTES == 1048576,
        LEDGER_COUNTER_BITS * 3 <= LEDGER_FINALIZED_SHIFT,
        LEDGER_COUNTER_MAX == (1u64 << LEDGER_COUNTER_BITS) - 1u64,
{
    assert((1u64 << 20u64) - 1u64 == 1048575u64) by (bit_vector);
}

pub proof fn lemma_gemm_element_count_bounded(m: int, n: int, k: int, batch: int)
    requires
        gemm_dims_valid(m, n, k, batch),
    ensures
        m * n >= 1,
        m * k >= 1,
        k * n >= 1,
        m * n <= MAX_GEMM_DIM * MAX_GEMM_DIM,
{
    assert(m * n >= 1 && m * k >= 1 && k * n >= 1) by (nonlinear_arith)
        requires
            m > 0, n > 0, k > 0;
    assert(m * n <= MAX_GEMM_DIM * MAX_GEMM_DIM) by (nonlinear_arith)
        requires
            m > 0, n > 0, m <= MAX_GEMM_DIM, n <= MAX_GEMM_DIM;
}

pub proof fn lemma_nvrtc_rejects_empty_and_oversized(major: int, minor: int)
    ensures
        !nvrtc_opts_valid(0, major, minor),
        !nvrtc_opts_valid(MAX_NVRTC_SOURCE_BYTES + 1, major, minor),
{
}

pub proof fn lemma_ledger_lanes_disjoint()
    ensures
        lane_shift(0u8) + LEDGER_COUNTER_BITS <= lane_shift(1u8),
        lane_shift(1u8) + LEDGER_COUNTER_BITS <= lane_shift(2u8),
        lane_shift(2u8) + LEDGER_COUNTER_BITS <= LEDGER_FINALIZED_SHIFT,
{
}

pub proof fn lemma_finalized_is_absorbing(raw: u64, lane: u8)
    requires
        is_finalized(raw),
    ensures
        !can_record(raw, lane),
{
}

pub proof fn lemma_record_step_stays_in_lane(raw: u64, lane: u8)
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
