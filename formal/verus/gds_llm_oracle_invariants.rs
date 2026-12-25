// Verus invariants for the differential PcieP2p vs UsbUaspStaged vs CpuStaged
// LLM weight-streaming oracle verifier (`DAB-1094`, `DAB-1081`).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const RATIO_SCALE_X100: u64 = 100;
pub const MAX_ORACLE_BATCH_SAMPLES: usize = 64;

pub const TRANS_PCIE_P2P: u8 = 0;
pub const TRANS_USB_UASP_STAGED: u8 = 1;
pub const TRANS_CPU_STAGED: u8 = 2;
pub const TRANS_DENIED: u8 = 3;

pub open spec fn spec_transports_admissible(p2p_t: u8, uasp_t: u8, cpu_t: u8) -> bool {
    &&& p2p_t == TRANS_PCIE_P2P
    &&& uasp_t == TRANS_USB_UASP_STAGED
    &&& cpu_t == TRANS_CPU_STAGED
    &&& p2p_t != TRANS_DENIED
    &&& uasp_t != TRANS_DENIED
    &&& cpu_t != TRANS_DENIED
}

pub open spec fn spec_zero_copy_verified(p2p_copies: u32, uasp_copies: u32, cpu_copies: u32) -> bool {
    p2p_copies == 0u32 && uasp_copies > 0u32 && cpu_copies > 0u32
}

pub open spec fn spec_oracle_accepts(
    p2p_t: u8,
    uasp_t: u8,
    cpu_t: u8,
    p2p_copies: u32,
    uasp_copies: u32,
    cpu_copies: u32,
    require_zero_copy: bool,
    p2p_ttft: nat,
    max_ttft: nat,
    p2p_moe: nat,
    max_moe: nat,
    ratio_uasp: nat,
    min_ratio_uasp: nat,
    ratio_cpu: nat,
    min_ratio_cpu: nat,
) -> bool {
    &&& spec_transports_admissible(p2p_t, uasp_t, cpu_t)
    &&& (!require_zero_copy || spec_zero_copy_verified(p2p_copies, uasp_copies, cpu_copies))
    &&& p2p_ttft <= max_ttft
    &&& p2p_moe <= max_moe
    &&& ratio_uasp >= min_ratio_uasp
    &&& ratio_cpu >= min_ratio_cpu
}

pub open spec fn spec_batch_latch_next(cur: u8, req: u8) -> u8 {
    if cur >= req { cur } else { req }
}

/// Any sample tagged TRANS_DENIED causes oracle rejection.
proof fn lemma_denied_transport_rejected(p2p_t: u8, uasp_t: u8, cpu_t: u8)
    requires
        p2p_t == TRANS_DENIED || uasp_t == TRANS_DENIED || cpu_t == TRANS_DENIED,
    ensures
        !spec_transports_admissible(p2p_t, uasp_t, cpu_t),
{
}

/// When zero-copy is required, any host copy on PcieP2p is rejected.
proof fn lemma_p2p_copy_violates_zero_copy(p2p_copies: u32, uasp_copies: u32, cpu_copies: u32)
    requires
        p2p_copies > 0u32,
    ensures
        !spec_zero_copy_verified(p2p_copies, uasp_copies, cpu_copies),
{
}

/// Positive P2P advantage holds strictly when uasp_ttft > p2p_ttft and moe_uasp > moe_p2p.
proof fn lemma_ttft_and_moe_deltas_positive(
    p2p_ttft: nat,
    uasp_ttft: nat,
    p2p_moe: nat,
    uasp_moe: nat,
)
    requires
        uasp_ttft > p2p_ttft,
        uasp_moe > p2p_moe,
    ensures
        uasp_ttft - p2p_ttft > 0,
        uasp_moe - p2p_moe > 0,
{
}

/// Overflow-safe cold-load MB/s quotient preserves exact denominator positivity.
proof fn lemma_cold_load_mbps_nonzero_when_bytes_cover_elapsed(bytes: u64, elapsed_ns: u64)
    requires
        elapsed_ns > 0u64,
        (bytes as int) * 1000 >= (elapsed_ns as int),
    ensures
        ((bytes as int) * 1000) / (elapsed_ns as int) >= 1,
{
    assert(((bytes as int) * 1000) / (elapsed_ns as int) >= 1) by (nonlinear_arith)
        requires
            elapsed_ns > 0u64,
            (bytes as int) * 1000 >= (elapsed_ns as int);
}

/// Batch latch is strictly monotonic and FailedLatched (2) permanently dominates Verified (1).
proof fn lemma_batch_latch_monotonic_and_absorbing(cur: u8, r1: u8, r2: u8)
    requires
        cur <= 2u8,
        r1 <= 2u8,
        r2 <= 2u8,
    ensures
        spec_batch_latch_next(cur, r1) >= cur,
        spec_batch_latch_next(spec_batch_latch_next(cur, r1), r2) >= spec_batch_latch_next(cur, r1),
        cur == 2u8 ==> spec_batch_latch_next(cur, r1) == 2u8,
        spec_batch_latch_next(cur, r1) == 2u8
            ==> spec_batch_latch_next(spec_batch_latch_next(cur, r1), r2) == 2u8,
{
}

/// Ratio acceptance implies both speedup floors are met.
proof fn lemma_oracle_accept_guarantees_speedup_floors(
    p2p_t: u8,
    uasp_t: u8,
    cpu_t: u8,
    p2p_copies: u32,
    uasp_copies: u32,
    cpu_copies: u32,
    require_zero_copy: bool,
    p2p_ttft: nat,
    max_ttft: nat,
    p2p_moe: nat,
    max_moe: nat,
    ratio_uasp: nat,
    min_ratio_uasp: nat,
    ratio_cpu: nat,
    min_ratio_cpu: nat,
)
    requires
        spec_oracle_accepts(
            p2p_t,
            uasp_t,
            cpu_t,
            p2p_copies,
            uasp_copies,
            cpu_copies,
            require_zero_copy,
            p2p_ttft,
            max_ttft,
            p2p_moe,
            max_moe,
            ratio_uasp,
            min_ratio_uasp,
            ratio_cpu,
            min_ratio_cpu,
        ),
    ensures
        ratio_uasp >= min_ratio_uasp,
        ratio_cpu >= min_ratio_cpu,
        p2p_ttft <= max_ttft,
        p2p_moe <= max_moe,
{
}

fn main() {}

} // verus!
