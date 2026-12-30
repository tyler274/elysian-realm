//! Standalone Verus proof for Wave 85 Track 85G-Perf/Book (`elysian-pnr-sta-bench`).
//! Refs DAB-1439, DAB-1440, DAB-1441, DAB-1442, DAB-1443, DAB-1444.

use vstd::prelude::*;

verus! {

pub const DEFAULT_STAGE_BUDGET_NS: u64 = 10000000;
pub const MAX_RATIO_BPS: u64 = 1000000;
pub const MAX_CELLS: usize = 256;
pub const MAX_STATIC_FRAMES: u32 = 16384;
pub const MAX_SIM_STAGES: usize = 64;
pub const MAX_STA_NODES: usize = 64;

pub open spec fn spec_dfx_isolated(
    s_start: u32,
    s_count: u32,
    w_start: u32,
    w_count: u32,
) -> bool {
    if s_count == 0 || w_count == 0 {
        false
    } else if s_start as int + s_count as int > MAX_STATIC_FRAMES as int
        || w_start as int + w_count as int > MAX_STATIC_FRAMES as int
    {
        false
    } else {
        (w_start as int + w_count as int) <= s_start as int
            || w_start as int >= (s_start as int + s_count as int)
    }
}

pub open spec fn spec_rects_overlap(
    ax: u32,
    ay: u32,
    aw: u32,
    ah: u32,
    bx: u32,
    by: u32,
    bw: u32,
    bh: u32,
) -> bool {
    let ax2 = ax as int + aw as int;
    let ay2 = ay as int + ah as int;
    let bx2 = bx as int + bw as int;
    let by2 = by as int + bh as int;
    (ax as int) < bx2 && (bx as int) < ax2 && (ay as int) < by2 && (by as int) < ay2
}

pub open spec fn spec_resolve4(a: u8, b: u8) -> u8 {
    if a == 3 {
        b
    } else if b == 3 {
        a
    } else if a == 0 && b == 0 {
        0
    } else if a == 1 && b == 1 {
        1
    } else {
        2
    }
}

pub open spec fn spec_speedup_bps(baseline_ns: u64, candidate_ns: u64) -> u64 {
    if candidate_ns == 0 {
        0
    } else {
        let wide: int = ((baseline_ns as int) * 10000) / (candidate_ns as int);
        if wide > (MAX_RATIO_BPS as int) {
            MAX_RATIO_BPS
        } else {
            wide as u64
        }
    }
}

pub open spec fn spec_is_within_budget_ns(value_ns: u64, budget_ns: u64) -> bool {
    value_ns <= budget_ns
}

pub proof fn lemma_dfx_isolated_disjoint(
    s_start: u32,
    s_count: u32,
    w_start: u32,
    w_count: u32,
)
    requires
        spec_dfx_isolated(s_start, s_count, w_start, w_count),
    ensures
        w_start as int + w_count as int <= s_start as int
            || w_start as int >= s_start as int + s_count as int,
        w_start as int + w_count as int <= MAX_STATIC_FRAMES as int,
{
}

pub proof fn lemma_dfx_zero_count_rejected(s_start: u32, s_count: u32, w_start: u32)
    ensures
        !spec_dfx_isolated(s_start, s_count, w_start, 0),
        !spec_dfx_isolated(s_start, 0, w_start, 1),
{
}

pub proof fn lemma_rects_overlap_symmetric(
    ax: u32,
    ay: u32,
    aw: u32,
    ah: u32,
    bx: u32,
    by: u32,
    bw: u32,
    bh: u32,
)
    ensures
        spec_rects_overlap(ax, ay, aw, ah, bx, by, bw, bh)
            == spec_rects_overlap(bx, by, bw, bh, ax, ay, aw, ah),
{
}

pub proof fn lemma_resolve4_commutative(a: u8, b: u8)
    requires
        a < 4,
        b < 4,
    ensures
        spec_resolve4(a, b) == spec_resolve4(b, a),
{
}

pub proof fn lemma_resolve4_z_identity(a: u8)
    requires
        a < 4,
    ensures
        spec_resolve4(a, 3) == a,
        spec_resolve4(3, a) == a,
{
}

pub proof fn lemma_speedup_bps_bounded(baseline_ns: u64, candidate_ns: u64)
    ensures
        spec_speedup_bps(baseline_ns, candidate_ns) <= MAX_RATIO_BPS,
{
}

pub proof fn lemma_speedup_zero_candidate(baseline_ns: u64)
    ensures
        spec_speedup_bps(baseline_ns, 0) == 0,
{
}

pub proof fn lemma_budget_monotone(a: u64, b: u64, budget: u64)
    requires
        a <= b,
        spec_is_within_budget_ns(b, budget),
    ensures
        spec_is_within_budget_ns(a, budget),
{
}

pub proof fn lemma_stage_bounds_positive()
    ensures
        MAX_CELLS > 0,
        MAX_SIM_STAGES == MAX_STA_NODES,
        DEFAULT_STAGE_BUDGET_NS > 0,
{
}

} // verus!

fn main() {}
