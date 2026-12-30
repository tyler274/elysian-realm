//! Standalone Verus proof for Wave 84 Track 84F (`elysian-fpga-eda-bench`).
//! Refs DAB-1434, DAB-1435, DAB-1437, DAB-1438.

use vstd::prelude::*;

verus! {

pub const DEFAULT_PR_BUDGET_US: u64 = 1000;
pub const DEFAULT_PR_BUDGET_NS: u64 = 1000000;
pub const MAX_RATIO_BPS: u64 = 1000000;
pub const MAX_AIG_NODES: usize = 4096;
pub const POISON_U32: u32 = 0xFFFFFFFF;
pub const MAX_ACCEL_DESC_LEN: u32 = 16777216;

pub open spec fn spec_is_valid_pr_transition(from: u8, to: u8) -> bool {
    if from == 5 {
        false
    } else if to == 5 {
        true
    } else {
        (from == 0 && to == 1)
            || (from == 1 && to == 2)
            || (from == 1 && to == 0)
            || (from == 2 && to == 3)
            || (from == 3 && to == 4)
            || (from == 4 && to == 1)
            || (from == 4 && to == 0)
    }
}

pub open spec fn spec_is_within_budget_ns(value_ns: u64, budget_ns: u64) -> bool {
    value_ns <= budget_ns
}

pub open spec fn spec_is_poison_u32(val: u32) -> bool {
    val == POISON_U32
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

pub open spec fn spec_aig_can_push(len: usize) -> bool {
    len < MAX_AIG_NODES
}

pub open spec fn spec_desc_len_valid(len: u32) -> bool {
    len > 0 && len <= MAX_ACCEL_DESC_LEN && len != POISON_U32
}

pub proof fn lemma_budget_units_consistent()
    ensures
        DEFAULT_PR_BUDGET_US * 1000 == DEFAULT_PR_BUDGET_NS,
{
}

pub proof fn lemma_pr_faulted_is_absorbing(to: u8)
    ensures
        !spec_is_valid_pr_transition(5, to),
{
}

pub proof fn lemma_pr_any_non_faulted_can_fault(from: u8)
    requires
        from != 5,
    ensures
        spec_is_valid_pr_transition(from, 5),
{
}

pub proof fn lemma_pr_programming_requires_decoupled(from: u8)
    requires
        spec_is_valid_pr_transition(from, 3),
    ensures
        from == 2,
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

pub proof fn lemma_speedup_bps_bounded(baseline_ns: u64, candidate_ns: u64)
    ensures
        spec_speedup_bps(baseline_ns, candidate_ns) <= MAX_RATIO_BPS,
{
}

pub proof fn lemma_speedup_zero_candidate_is_zero(baseline_ns: u64)
    ensures
        spec_speedup_bps(baseline_ns, 0) == 0,
{
}

pub proof fn lemma_poison_u32_rejected()
    ensures
        spec_is_poison_u32(POISON_U32),
        !spec_desc_len_valid(POISON_U32),
        !spec_desc_len_valid(0),
{
}

pub proof fn lemma_aig_push_stays_within_cap(len: usize)
    requires
        spec_aig_can_push(len),
    ensures
        len + 1 <= MAX_AIG_NODES,
{
}

pub proof fn lemma_desc_len_bounded(len: u32)
    requires
        spec_desc_len_valid(len),
    ensures
        1 <= len && len <= MAX_ACCEL_DESC_LEN,
{
}

} // verus!

fn main() {}
