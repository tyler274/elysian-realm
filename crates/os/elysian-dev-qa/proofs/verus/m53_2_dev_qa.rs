//! Standalone Verus proof suite for `M53.2` (`DAB-3454`): `elysian-dev-qa`.

use vstd::prelude::*;

verus! {

pub const QA_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const QA_COMPLETE_BIT: u64 = 0x4000_0000_0000_0000u64;
pub const QA_EPOCH_MASK: u64 = 0xFFFF_FFFFu64;
pub const MAX_SCORE_BP: u32 = 10_000u32;
pub const SUITE_COUNT: usize = 6usize;

pub open spec fn spec_pack_qa_latch(faulted: bool, completed: bool, epoch: u32) -> u64 {
    let f = if faulted { QA_FAULT_BIT } else { 0u64 };
    let c = if !faulted && completed { QA_COMPLETE_BIT } else { 0u64 };
    f | c | ((epoch as u64) & QA_EPOCH_MASK)
}

pub open spec fn spec_compute_score_bp(passed: u32, total: u32) -> u32 {
    if total == 0u32 {
        0u32
    } else {
        let clamped: int = if passed > total { total as int } else { passed as int };
        ((clamped * (MAX_SCORE_BP as int)) / (total as int)) as u32
    }
}

pub open spec fn spec_budget_pass(
    passed_checks: u32,
    min_passed_checks: u32,
    failed_checks: u32,
    max_failed_checks: u32,
    p95_latency_us: u64,
    max_p95_latency_us: u64,
    idle_cpu_permille: u64,
    max_idle_cpu_permille: u64,
    zombies: u32,
    max_zombies: u32,
    free_mib: u64,
    min_free_mib: u64,
    require_durability: bool,
    durability_ok: bool,
) -> bool {
    passed_checks >= min_passed_checks
        && failed_checks <= max_failed_checks
        && p95_latency_us <= max_p95_latency_us
        && idle_cpu_permille <= max_idle_cpu_permille
        && zombies <= max_zombies
        && free_mib >= min_free_mib
        && (!require_durability || durability_ok)
}

proof fn lemma_pack_qa_latch_roundtrip(faulted: bool, completed: bool, epoch: u32)
    ensures
        ((spec_pack_qa_latch(faulted, completed, epoch) & QA_FAULT_BIT) != 0u64) == faulted,
        ((spec_pack_qa_latch(faulted, completed, epoch) & QA_COMPLETE_BIT) != 0u64)
            == (!faulted && completed),
        (spec_pack_qa_latch(faulted, completed, epoch) & QA_EPOCH_MASK) == (epoch as u64),
{
    assert(((spec_pack_qa_latch(faulted, completed, epoch) & 0x8000_0000_0000_0000u64) != 0u64)
        == faulted) by (bit_vector);
    assert(((spec_pack_qa_latch(faulted, completed, epoch) & 0x4000_0000_0000_0000u64) != 0u64)
        == (!faulted && completed)) by (bit_vector);
    assert((spec_pack_qa_latch(faulted, completed, epoch) & 0xFFFF_FFFFu64) == (epoch as u64))
        by (bit_vector);
}

proof fn lemma_fault_dominates_complete(epoch: u32)
    ensures
        (spec_pack_qa_latch(true, true, epoch) & QA_FAULT_BIT) != 0u64,
        (spec_pack_qa_latch(true, true, epoch) & QA_COMPLETE_BIT) == 0u64,
{
    assert((spec_pack_qa_latch(true, true, epoch) & 0x8000_0000_0000_0000u64) != 0u64)
        by (bit_vector);
    assert((spec_pack_qa_latch(true, true, epoch) & 0x4000_0000_0000_0000u64) == 0u64)
        by (bit_vector);
}

proof fn lemma_score_bp_bounded(passed: u32, total: u32)
    ensures
        spec_compute_score_bp(passed, total) <= MAX_SCORE_BP,
        total == 0u32 ==> spec_compute_score_bp(passed, total) == 0u32,
        total > 0u32 && passed >= total ==> spec_compute_score_bp(passed, total) == MAX_SCORE_BP,
{
    if total > 0u32 {
        let clamped: int = if passed > total { total as int } else { passed as int };
        let t: int = total as int;
        assert(clamped * 10_000int <= t * 10_000int) by (nonlinear_arith)
            requires clamped <= t;
        assert((clamped * 10_000int) / t <= 10_000int) by (nonlinear_arith)
            requires t > 0int && clamped * 10_000int <= t * 10_000int;
        if passed >= total {
            assert((t * 10_000int) / t == 10_000int) by (nonlinear_arith)
                requires t > 0int;
        }
    }
}

proof fn lemma_budget_pass_fail_closed(
    passed_checks: u32,
    min_passed_checks: u32,
    failed_checks: u32,
    max_failed_checks: u32,
    p95_latency_us: u64,
    max_p95_latency_us: u64,
    idle_cpu_permille: u64,
    max_idle_cpu_permille: u64,
    zombies: u32,
    max_zombies: u32,
    free_mib: u64,
    min_free_mib: u64,
    require_durability: bool,
    durability_ok: bool,
)
    ensures
        zombies > max_zombies
            ==> !spec_budget_pass(
                passed_checks,
                min_passed_checks,
                failed_checks,
                max_failed_checks,
                p95_latency_us,
                max_p95_latency_us,
                idle_cpu_permille,
                max_idle_cpu_permille,
                zombies,
                max_zombies,
                free_mib,
                min_free_mib,
                require_durability,
                durability_ok,
            ),
        (require_durability && !durability_ok)
            ==> !spec_budget_pass(
                passed_checks,
                min_passed_checks,
                failed_checks,
                max_failed_checks,
                p95_latency_us,
                max_p95_latency_us,
                idle_cpu_permille,
                max_idle_cpu_permille,
                zombies,
                max_zombies,
                free_mib,
                min_free_mib,
                require_durability,
                durability_ok,
            ),
{
}

proof fn lemma_suite_count_is_six()
    ensures
        SUITE_COUNT == 6usize,
        spec_compute_score_bp(6u32, 6u32) == 10_000u32,
        spec_compute_score_bp(3u32, 6u32) == 5_000u32,
        spec_compute_score_bp(0u32, 6u32) == 0u32,
{
}

} // verus!

fn main() {}
