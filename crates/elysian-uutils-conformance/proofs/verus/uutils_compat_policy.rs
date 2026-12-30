// Verus proof of tiered Rust uutils coreutils policy, parity ratchet, and
// absorbing fallback latch invariants (DAB-1502).
//
// Standalone model verified without --crate-type=lib.

use vstd::prelude::*;

verus! {

pub const MAX_FALLBACK_ENTRIES: usize = 64;
pub const MAX_PATH_BYTES: usize = 256;
pub const MAX_UTILITY_NAME_BYTES: usize = 64;
pub const MAX_COMPAT_CASES: usize = 256;
pub const MIN_PARITY_BPS: u32 = 9500;
pub const FULL_PARITY_BPS: u32 = 10000;

pub open spec fn mode_rank(mode: nat) -> nat {
    if mode == 0 {
        0
    } else if mode == 1 {
        1
    } else {
        2
    }
}

pub open spec fn compute_parity_bps_spec(passed: nat, total: nat) -> nat {
    if total == 0 {
        0
    } else {
        let clamped = if passed > total { total } else { passed };
        (clamped * (FULL_PARITY_BPS as nat)) / total
    }
}

pub open spec fn non_regression_spec(
    baseline_bps: nat,
    candidate_bps: nat,
    baseline_pass: nat,
    candidate_pass: nat,
) -> bool {
    candidate_bps >= baseline_bps && candidate_pass >= baseline_pass
}

pub open spec fn fallback_allowed_spec(
    mode: nat,
    entry_count: nat,
    is_nix_store_path: bool,
    is_safe_bare_name: bool,
    is_duplicate: bool,
) -> bool {
    &&& entry_count <= (MAX_FALLBACK_ENTRIES as nat)
    &&& !is_duplicate
    &&& if mode == 2 {
        is_nix_store_path
    } else {
        is_nix_store_path || is_safe_bare_name
    }
}

pub open spec fn policy_safe_spec(
    stdenv_override: bool,
    path_safe: bool,
    fallback_ok: bool,
) -> bool {
    !stdenv_override && path_safe && fallback_ok
}

pub open spec fn syscall_surface_safe_spec(
    has_symlink_escape: bool,
    has_toctou_race: bool,
    has_path_hijack: bool,
) -> bool {
    !has_symlink_escape && !has_toctou_race && !has_path_hijack
}

pub open spec fn latch_step_spec(tripped: bool, events: nat, trigger: bool) -> (bool, nat) {
    if trigger {
        (true, events + 1)
    } else {
        (tripped, events)
    }
}

pub proof fn parity_bps_zero_when_empty(passed: nat)
    ensures
        compute_parity_bps_spec(passed, 0) == 0,
{
}

pub proof fn parity_bps_bounded(passed: nat, total: nat)
    ensures
        compute_parity_bps_spec(passed, total) <= (FULL_PARITY_BPS as nat),
{
    if total > 0 {
        let clamped = if passed > total { total } else { passed };
        assert(clamped <= total);
        assert(clamped * (FULL_PARITY_BPS as nat) <= total * (FULL_PARITY_BPS as nat)) by (nonlinear_arith)
            requires
                clamped <= total,
        {
        };
        assert((clamped * (FULL_PARITY_BPS as nat)) / total <= (FULL_PARITY_BPS as nat)) by (nonlinear_arith)
            requires
                total > 0,
                clamped * (FULL_PARITY_BPS as nat) <= total * (FULL_PARITY_BPS as nat),
        {
        };
    }
}

pub proof fn parity_bps_full_when_all_pass(total: nat)
    requires
        total > 0,
    ensures
        compute_parity_bps_spec(total, total) == (FULL_PARITY_BPS as nat),
{
    assert((total * (FULL_PARITY_BPS as nat)) / total == (FULL_PARITY_BPS as nat)) by (nonlinear_arith)
        requires
            total > 0,
    {
    };
}

pub proof fn baseline_non_regression_reflexive(bps: nat, passed: nat)
    ensures
        non_regression_spec(bps, bps, passed, passed),
{
}

pub proof fn baseline_non_regression_transitive(
    b0: nat,
    b1: nat,
    b2: nat,
    p0: nat,
    p1: nat,
    p2: nat,
)
    requires
        non_regression_spec(b0, b1, p0, p1),
        non_regression_spec(b1, b2, p1, p2),
    ensures
        non_regression_spec(b0, b2, p0, p2),
{
}

pub proof fn baseline_drop_rejected(b_bps: nat, c_bps: nat, b_pass: nat, c_pass: nat)
    requires
        c_bps < b_bps || c_pass < b_pass,
    ensures
        !non_regression_spec(b_bps, c_bps, b_pass, c_pass),
{
}

pub proof fn mode_strictness_monotonic()
    ensures
        mode_rank(0) < mode_rank(1),
        mode_rank(1) < mode_rank(2),
{
}

pub proof fn strict_l1_requires_nix_store_only(
    entry_count: nat,
    is_nix_store_path: bool,
    is_safe_bare_name: bool,
    is_duplicate: bool,
)
    requires
        fallback_allowed_spec(2, entry_count, is_nix_store_path, is_safe_bare_name, is_duplicate),
    ensures
        is_nix_store_path,
        !is_duplicate,
        entry_count <= (MAX_FALLBACK_ENTRIES as nat),
{
}

pub proof fn fallback_rejects_escape_and_overflow(
    mode: nat,
    entry_count: nat,
    is_duplicate: bool,
)
    ensures
        !fallback_allowed_spec(mode, entry_count, false, false, is_duplicate),
        !fallback_allowed_spec(mode, (MAX_FALLBACK_ENTRIES as nat) + 1, true, true, false),
        !fallback_allowed_spec(mode, 1, true, true, true),
{
}

pub proof fn stdenv_override_always_rejected(path_safe: bool, fallback_ok: bool)
    ensures
        !policy_safe_spec(true, path_safe, fallback_ok),
{
}

pub proof fn symlink_toctou_and_path_hijack_rejected()
    ensures
        !syscall_surface_safe_spec(true, false, false),
        !syscall_surface_safe_spec(false, true, false),
        !syscall_surface_safe_spec(false, false, true),
        syscall_surface_safe_spec(false, false, false),
{
}

pub proof fn fallback_latch_absorbing(tripped: bool, events: nat, trigger: bool)
    ensures
        ({
            let (next_tripped, next_events) = latch_step_spec(tripped, events, trigger);
            (tripped ==> next_tripped)
                && (trigger ==> next_tripped)
                && next_events >= events
        }),
{
}

pub proof fn min_parity_within_full()
    ensures
        (MIN_PARITY_BPS as nat) <= (FULL_PARITY_BPS as nat),
        (MAX_PATH_BYTES as nat) >= (MAX_UTILITY_NAME_BYTES as nat),
        (MAX_COMPAT_CASES as nat) >= (MAX_FALLBACK_ENTRIES as nat),
{
}

} // verus!

fn main() {}
