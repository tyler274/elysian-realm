// Standalone Verus model for Wave 94 Track 94B (DAB-1648, M35.2):
// Degraded-mode soak invariants, OOM quota fail-closed shedding, NFSv4.2/RDMA
// link-flap fencing, monotonic severity latch, and baseline non-regression.

use vstd::prelude::*;

verus! {

pub const SOAK_SCENARIO_COUNT: usize = 6;
pub const SOAK_FS_COUNT: usize = 4;
pub const MAX_SOAK_STEPS: u32 = 128;
pub const MAX_LINK_FLAPS: u32 = 8;
pub const MAX_OOM_PRESSURE_PCT: u32 = 100;
pub const FULL_PASS_BPS: u32 = 10000;

pub open spec fn health_rank_spec(tag: nat) -> nat {
    if tag == 0 {
        0 // Healthy
    } else if tag == 1 {
        1 // Degraded
    } else {
        2 // Faulted
    }
}

pub open spec fn escalate_spec(cur: nat, next: nat) -> nat {
    if health_rank_spec(next) > health_rank_spec(cur) {
        next
    } else {
        cur
    }
}

pub open spec fn oom_health_spec(used: nat, quota: nat) -> nat {
    if quota == 0 || used > quota {
        2
    } else {
        let pct = (used * (MAX_OOM_PRESSURE_PCT as nat)) / quota;
        if pct <= 80 {
            0
        } else if pct <= 95 {
            1
        } else {
            2
        }
    }
}

pub open spec fn link_flap_health_spec(flaps: nat) -> nat {
    if flaps == 0 {
        0
    } else if flaps <= (MAX_LINK_FLAPS as nat) {
        1
    } else {
        2
    }
}

pub open spec fn pass_bps_spec(passed: nat, total: nat) -> nat {
    if total == 0 {
        0
    } else {
        let clamped = if passed > total { total } else { passed };
        (clamped * (FULL_PASS_BPS as nat)) / total
    }
}

pub open spec fn non_regression_spec(bp: nat, cp: nat, bb: nat, cb: nat) -> bool {
    cp >= bp && cb >= bb
}

pub proof fn faulted_is_absorbing(other: nat)
    ensures
        escalate_spec(2, other) == 2,
        health_rank_spec(2) >= health_rank_spec(other),
{
}

pub proof fn escalate_monotonic(cur: nat, next: nat)
    ensures
        health_rank_spec(escalate_spec(cur, next)) >= health_rank_spec(cur),
{
}

pub proof fn oom_zero_quota_or_overuse_faults(used: nat, quota: nat)
    requires
        quota == 0 || used > quota,
    ensures
        oom_health_spec(used, quota) == 2,
{
}

pub proof fn link_flap_over_cap_fences(flaps: nat)
    requires
        flaps > (MAX_LINK_FLAPS as nat),
    ensures
        link_flap_health_spec(flaps) == 2,
{
}

pub proof fn link_flap_zero_is_healthy()
    ensures
        link_flap_health_spec(0) == 0,
{
}

pub proof fn pass_bps_bounded(passed: nat, total: nat)
    ensures
        pass_bps_spec(passed, total) <= (FULL_PASS_BPS as nat),
{
    if total > 0 {
        let clamped = if passed > total { total } else { passed };
        assert(clamped * (FULL_PASS_BPS as nat) <= total * (FULL_PASS_BPS as nat)) by (nonlinear_arith)
            requires
                clamped <= total,
        {
        };
        assert((clamped * (FULL_PASS_BPS as nat)) / total <= (FULL_PASS_BPS as nat)) by (nonlinear_arith)
            requires
                total > 0,
                clamped * (FULL_PASS_BPS as nat) <= total * (FULL_PASS_BPS as nat),
        {
        };
    }
}

pub proof fn non_regression_rejects_drop(bp: nat, cp: nat, bb: nat, cb: nat)
    requires
        cp < bp || cb < bb,
    ensures
        !non_regression_spec(bp, cp, bb, cb),
{
}

pub proof fn soak_constants_valid()
    ensures
        (SOAK_SCENARIO_COUNT as nat) == 6,
        (SOAK_FS_COUNT as nat) == 4,
        (MAX_SOAK_STEPS as nat) >= (SOAK_SCENARIO_COUNT as nat),
        (MAX_OOM_PRESSURE_PCT as nat) == 100,
{
}

} // verus!

fn main() {}
