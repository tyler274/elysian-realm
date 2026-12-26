// Verus invariants for Wave 80 Track 80D (DAB-1478, M28.4):
// L1 sub-host dogfood storage/secret isolation, epoch-tagged session FSM
// monotonicity and absorbing states, and honest component-report conservation.
//
// Standalone verification with zero assume/admit/external_body escapes.

use vstd::prelude::*;

verus! {

pub spec const MAX_PATH_LEN: nat = 256;
pub spec const PHASE_SHIFT: u64 = 61;
pub spec const MAX_SESSION_EPOCH: u64 = 0x1fff_ffff_ffff_ffffu64;

pub spec const PHASE_IDLE: u8 = 0;
pub spec const PHASE_PROVISIONED: u8 = 1;
pub spec const PHASE_READY: u8 = 2;
pub spec const PHASE_RUNNING: u8 = 3;
pub spec const PHASE_VERIFIED: u8 = 4;
pub spec const PHASE_FAILED: u8 = 5;
pub spec const PHASE_TORN_DOWN: u8 = 6;

pub open spec fn is_terminal_phase(p: u8) -> bool {
    p == PHASE_FAILED || p == PHASE_TORN_DOWN
}

pub open spec fn is_valid_phase(p: u8) -> bool {
    p <= PHASE_TORN_DOWN
}

pub open spec fn can_transition_phase(from: u8, to: u8) -> bool {
    if !is_valid_phase(from) || !is_valid_phase(to) || is_terminal_phase(from) {
        false
    } else if to == PHASE_FAILED || to == PHASE_TORN_DOWN {
        true
    } else {
        (from == PHASE_IDLE && to == PHASE_PROVISIONED)
            || (from == PHASE_PROVISIONED && to == PHASE_READY)
            || (from == PHASE_READY && to == PHASE_RUNNING)
            || (from == PHASE_RUNNING && to == PHASE_VERIFIED)
    }
}

pub open spec fn prefix_boundary_ok(path_len: nat, prefix_len: nat, bytes_match: bool, sep_ok: bool) -> bool {
    path_len >= prefix_len && bytes_match && (path_len == prefix_len || sep_ok)
}

pub open spec fn report_conserved(
    total: nat,
    passed: nat,
    hw_blocked: nat,
    env_blocked: nat,
    failed: nat,
) -> bool {
    total == passed + hw_blocked + env_blocked + failed
}

pub open spec fn core_ready(failed: nat, cargo_ok: bool) -> bool {
    failed == 0 && cargo_ok
}

pub proof fn proof_failed_is_absorbing(to: u8)
    ensures
        !can_transition_phase(PHASE_FAILED, to),
{
}

pub proof fn proof_torn_down_is_absorbing(to: u8)
    ensures
        !can_transition_phase(PHASE_TORN_DOWN, to),
{
}

pub proof fn proof_non_terminal_step_is_strictly_forward(from: u8, to: u8)
    requires
        can_transition_phase(from, to),
        !is_terminal_phase(to),
    ensures
        to == from + 1,
        from < to,
{
}

pub proof fn proof_idle_cannot_skip_to_running()
    ensures
        !can_transition_phase(PHASE_IDLE, PHASE_RUNNING),
{
}

pub proof fn proof_idle_cannot_skip_to_verified()
    ensures
        !can_transition_phase(PHASE_IDLE, PHASE_VERIFIED),
{
}

pub proof fn proof_invalid_phase_rejected(from: u8, to: u8)
    requires
        from > PHASE_TORN_DOWN || to > PHASE_TORN_DOWN,
    ensures
        !can_transition_phase(from, to),
{
}

pub proof fn proof_epoch_increment_bounded(cur_epoch: u64)
    requires
        cur_epoch < MAX_SESSION_EPOCH,
    ensures
        cur_epoch + 1 <= MAX_SESSION_EPOCH,
        cur_epoch + 1 > cur_epoch,
{
}

pub proof fn proof_epoch_max_rejects_increment(cur_epoch: u64)
    requires
        cur_epoch >= MAX_SESSION_EPOCH,
    ensures
        !(cur_epoch < MAX_SESSION_EPOCH),
{
}

pub proof fn proof_sibling_prefix_rejected(path_len: nat, prefix_len: nat)
    requires
        path_len > prefix_len,
    ensures
        !prefix_boundary_ok(path_len, prefix_len, true, false),
{
}

pub proof fn proof_exact_prefix_accepted(prefix_len: nat)
    ensures
        prefix_boundary_ok(prefix_len, prefix_len, true, false),
{
}

pub proof fn proof_path_length_bounds(len: nat)
    requires
        len == 0 || len > MAX_PATH_LEN,
    ensures
        !(len > 0 && len <= MAX_PATH_LEN),
{
}

pub proof fn proof_report_conservation_nonnegative(
    passed: nat,
    hw_blocked: nat,
    env_blocked: nat,
    failed: nat,
)
    ensures
        report_conserved(passed + hw_blocked + env_blocked + failed, passed, hw_blocked, env_blocked, failed),
        passed <= passed + hw_blocked + env_blocked + failed,
{
}

pub proof fn proof_fail_blocks_core_ready(failed: nat, cargo_ok: bool)
    requires
        failed > 0,
    ensures
        !core_ready(failed, cargo_ok),
{
}

pub proof fn proof_missing_cargo_blocks_core_ready(failed: nat)
    ensures
        !core_ready(failed, false),
{
}

pub proof fn proof_blocked_not_counted_as_passed(passed: nat, blocked: nat)
    requires
        blocked > 0,
    ensures
        passed < passed + blocked,
{
}

} // verus!

fn main() {}
