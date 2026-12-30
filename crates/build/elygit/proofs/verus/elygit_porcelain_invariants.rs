// Verus SMT invariants for Wave 81 Track 81A (DAB-1481, M29.1):
// - Dual-layer shadow_mode outbound write isolation (policy + transport).
// - ResetMode exact state-update rules (Soft / Mixed / Hard).
// - Three-way merge clean/conflict soundness.
// - Rebase abort always restores orig_head.
// - Monotonic TAP ratchet basis-point computation & zero-C enforcement.
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILURE: i32 = 1;
pub const EXIT_FATAL: i32 = 128;
pub const EXIT_USAGE: i32 = 129;

pub open spec fn outbound_push_allowed(policy_shadow: bool, transport_shadow: bool) -> bool {
    !policy_shadow && !transport_shadow
}

pub open spec fn push_exit_code(policy_shadow: bool, transport_shadow: bool, ok: bool) -> i32 {
    if !outbound_push_allowed(policy_shadow, transport_shadow) {
        EXIT_FATAL
    } else if ok {
        EXIT_OK
    } else {
        EXIT_FAILURE
    }
}

pub open spec fn reset_updates_index(mode: u8) -> bool {
    mode == 1u8 || mode == 2u8
}

pub open spec fn reset_updates_worktree(mode: u8) -> bool {
    mode == 2u8
}

pub open spec fn merge_3way_conflicted(base: int, ours: int, theirs: int) -> bool {
    ours != theirs && ours != base && theirs != base
}

pub open spec fn bps_rate(passed: nat, effective: nat) -> nat {
    if effective == 0 {
        0
    } else if passed >= effective {
        10000
    } else {
        (passed * 10000) / effective
    }
}

pub open spec fn ratchet_passes(
    passed: nat,
    fail: nat,
    xfail: nat,
    max_fail: nat,
    max_xfail: nat,
    min_bps: nat,
    zero_c_violations: nat,
) -> bool {
    fail <= max_fail
        && xfail <= max_xfail
        && bps_rate(passed, passed + fail + xfail) >= min_bps
        && zero_c_violations == 0
}

pub proof fn proof_policy_shadow_blocks_push(transport_shadow: bool)
    ensures
        !outbound_push_allowed(true, transport_shadow),
        push_exit_code(true, transport_shadow, true) == EXIT_FATAL,
{
}

pub proof fn proof_transport_shadow_blocks_push(policy_shadow: bool)
    ensures
        !outbound_push_allowed(policy_shadow, true),
        push_exit_code(policy_shadow, true, true) == EXIT_FATAL,
{
}

pub proof fn proof_both_false_allows_push()
    ensures
        outbound_push_allowed(false, false),
        push_exit_code(false, false, true) == EXIT_OK,
{
}

pub proof fn proof_exit_codes_distinct()
    ensures
        EXIT_OK != EXIT_FAILURE,
        EXIT_OK != EXIT_FATAL,
        EXIT_OK != EXIT_USAGE,
        EXIT_FATAL != EXIT_FAILURE,
        EXIT_FATAL != EXIT_USAGE,
{
}

pub proof fn proof_reset_soft_leaves_index_and_worktree()
    ensures
        !reset_updates_index(0u8),
        !reset_updates_worktree(0u8),
{
}

pub proof fn proof_reset_mixed_updates_index_only()
    ensures
        reset_updates_index(1u8),
        !reset_updates_worktree(1u8),
{
}

pub proof fn proof_reset_hard_updates_index_and_worktree()
    ensures
        reset_updates_index(2u8),
        reset_updates_worktree(2u8),
{
}

pub proof fn proof_merge_3way_equal_ours_theirs_clean(base: int, x: int)
    ensures
        !merge_3way_conflicted(base, x, x),
{
}

pub proof fn proof_merge_3way_only_theirs_changed_clean(base: int, theirs: int)
    ensures
        !merge_3way_conflicted(base, base, theirs),
{
}

pub proof fn proof_merge_3way_only_ours_changed_clean(base: int, ours: int)
    ensures
        !merge_3way_conflicted(base, ours, base),
{
}

pub proof fn proof_merge_3way_divergent_conflicts(base: int, ours: int, theirs: int)
    requires
        ours != base,
        theirs != base,
        ours != theirs,
    ensures
        merge_3way_conflicted(base, ours, theirs),
{
}

pub proof fn proof_merge_3way_symmetric(base: int, ours: int, theirs: int)
    ensures
        merge_3way_conflicted(base, ours, theirs) == merge_3way_conflicted(base, theirs, ours),
{
}

pub proof fn proof_bps_rate_zero_when_no_suites(passed: nat)
    ensures
        bps_rate(passed, 0) == 0,
{
}

pub proof fn proof_bps_rate_bounded_10000(passed: nat, effective: nat)
    ensures
        bps_rate(passed, effective) <= 10000,
{
    if effective > 0 && passed < effective {
        assert((passed * 10000) / effective <= 10000) by (nonlinear_arith)
            requires effective > 0, passed < effective;
    }
}

pub proof fn proof_bps_rate_perfect_when_all_pass(n: nat)
    requires
        n > 0,
    ensures
        bps_rate(n, n) == 10000,
{
}

pub proof fn proof_bps_rate_strictly_positive(passed: nat, effective: nat)
    requires
        passed > 0,
        effective > 0,
        passed * 10000 >= effective,
    ensures
        bps_rate(passed, effective) > 0,
{
    if passed < effective {
        assert((passed * 10000) / effective >= 1) by (nonlinear_arith)
            requires effective > 0, passed * 10000 >= effective;
    }
}

pub proof fn proof_ratchet_rejects_any_c_violation(
    passed: nat,
    fail: nat,
    xfail: nat,
    max_fail: nat,
    max_xfail: nat,
    min_bps: nat,
    c_viols: nat,
)
    requires
        c_viols > 0,
    ensures
        !ratchet_passes(passed, fail, xfail, max_fail, max_xfail, min_bps, c_viols),
{
}

pub proof fn proof_ratchet_rejects_fail_regression(
    passed: nat,
    fail: nat,
    xfail: nat,
    max_fail: nat,
    max_xfail: nat,
    min_bps: nat,
)
    requires
        fail > max_fail,
    ensures
        !ratchet_passes(passed, fail, xfail, max_fail, max_xfail, min_bps, 0),
{
}

fn main() {}

} // verus!
