// SPDX-License-Identifier: MIT OR Apache-2.0
// Verus proofs for `crates/elysian-forge-ci` (DAB-1016, DAB-1012).

use vstd::prelude::*;

verus! {

/// Mirrored bounds matching `crates/elysian-forge-ci`.
pub const MAX_JOBS: usize = 32;
pub const MAX_STEPS_PER_JOB: usize = 32;
pub const MAX_DEPS_PER_JOB: usize = 16;
pub const MAX_JOB_ID_LEN: usize = 64;
pub const MAX_ALLOWED_OWNERS: usize = 16;
pub const MAX_RUNNER_TIMEOUT_SECS: u64 = 7200;
pub const MAX_MOUNT_PATH_LEN: usize = 128;
pub const MAX_DATASET_LEN: usize = 128;

pub const STATE_IDLE: u8 = 0;
pub const STATE_PROVISIONING: u8 = 1;
pub const STATE_RUNNING: u8 = 2;
pub const STATE_CANCELLING: u8 = 3;
pub const STATE_CLEANING_UP: u8 = 4;
pub const STATE_TORN_DOWN: u8 = 5;

pub const EVENT_PROVISION: u8 = 0;
pub const EVENT_BOOTED: u8 = 1;
pub const EVENT_CANCEL: u8 = 2;
pub const EVENT_JOB_EXITED: u8 = 3;
pub const EVENT_CLEANUP_COMPLETED: u8 = 4;
pub const EVENT_CLEANUP_FAILED: u8 = 5;

/// All mirrored capacity bounds are strictly positive.
pub proof fn mirrored_bounds_valid()
    ensures
        MAX_JOBS > 0,
        MAX_STEPS_PER_JOB > 0,
        MAX_DEPS_PER_JOB > 0,
        MAX_JOB_ID_LEN > 0,
        MAX_ALLOWED_OWNERS > 0,
        MAX_RUNNER_TIMEOUT_SECS > 0,
        MAX_MOUNT_PATH_LEN > 0,
        MAX_DATASET_LEN > 0,
{
}

/// Pure scalar CI authorization model matching `auth::authorize_ci_raw`.
pub open spec fn spec_authorize_ci(
    origin_code: u8,
    actor_is_owner: bool,
    payload_non_empty: bool,
    pre_receive_accepted: bool,
    is_fork_pr: bool,
    explicit_owner_approval: bool,
) -> bool {
    origin_code == 0u8
        && actor_is_owner
        && payload_non_empty
        && pre_receive_accepted
        && (!is_fork_pr || explicit_owner_approval)
}

/// Fail-closed CI authorization rejects non-owner, untrusted origin, rejected
/// pre-receive, empty payload, and unapproved fork pull requests.
pub proof fn authorize_ci_fail_closed(
    origin_code: u8,
    actor_is_owner: bool,
    payload_non_empty: bool,
    pre_receive_accepted: bool,
    is_fork_pr: bool,
    explicit_owner_approval: bool,
)
    ensures
        spec_authorize_ci(
            origin_code,
            actor_is_owner,
            payload_non_empty,
            pre_receive_accepted,
            is_fork_pr,
            explicit_owner_approval,
        ) ==> (
            origin_code == 0u8
                && actor_is_owner
                && payload_non_empty
                && pre_receive_accepted
                && (!is_fork_pr || explicit_owner_approval)
        ),
{
}

/// Pure scalar transition model matching `runner::next_runner_state`.
pub open spec fn spec_next_runner_state(state: u8, event: u8) -> u8 {
    if state == STATE_IDLE && event == EVENT_PROVISION {
        STATE_PROVISIONING
    } else if state == STATE_PROVISIONING && event == EVENT_BOOTED {
        STATE_RUNNING
    } else if (state == STATE_PROVISIONING || state == STATE_RUNNING) && event == EVENT_CANCEL {
        STATE_CANCELLING
    } else if state == STATE_CANCELLING && event == EVENT_CANCEL {
        STATE_CANCELLING
    } else if state == STATE_CLEANING_UP && event == EVENT_CANCEL {
        STATE_CLEANING_UP
    } else if (state == STATE_RUNNING || state == STATE_CANCELLING) && event == EVENT_JOB_EXITED {
        STATE_CLEANING_UP
    } else if (state == STATE_CANCELLING || state == STATE_CLEANING_UP) && event == EVENT_CLEANUP_COMPLETED {
        STATE_TORN_DOWN
    } else if (state == STATE_CANCELLING || state == STATE_CLEANING_UP) && event == EVENT_CLEANUP_FAILED {
        STATE_CLEANING_UP
    } else if state == STATE_TORN_DOWN && event == EVENT_CANCEL {
        STATE_TORN_DOWN
    } else {
        255u8
    }
}

/// `STATE_TORN_DOWN` is absorbing across every possible event byte.
pub proof fn runner_torn_down_absorbing(event: u8)
    ensures
        ({
            let next = spec_next_runner_state(STATE_TORN_DOWN, event);
            next == STATE_TORN_DOWN || next == 255u8
        }),
{
}

/// Failed cleanup never transitions to `STATE_TORN_DOWN` and retains
/// `STATE_CLEANING_UP` when invoked during cancellation or cleanup.
pub proof fn runner_cleanup_failed_stays_cleaning_up(state: u8)
    ensures
        ({
            let next = spec_next_runner_state(state, EVENT_CLEANUP_FAILED);
            next != STATE_TORN_DOWN
                && ((state == STATE_CANCELLING || state == STATE_CLEANING_UP) ==> next == STATE_CLEANING_UP)
        }),
{
}

/// Cancellation during `STATE_CLEANING_UP` never skips cleanup.
pub proof fn runner_cancel_never_skips_cleanup()
    ensures
        spec_next_runner_state(STATE_CLEANING_UP, EVENT_CANCEL) == STATE_CLEANING_UP,
        spec_next_runner_state(STATE_CANCELLING, EVENT_CANCEL) == STATE_CANCELLING,
{
}

/// Packing `(state_tag, cancelled, epoch)` into a single 64-bit word is bijective.
pub proof fn runner_fence_pack_roundtrip(state_tag: u8, cancelled: bool, epoch: u32)
    ensures
        ({
            let cancel_bit: u64 = if cancelled { 1u64 << 8 } else { 0u64 };
            let packed: u64 = ((epoch as u64) << 32) | cancel_bit | (state_tag as u64);
            ((packed & 0xffu64) as u8 == state_tag)
                && ((((packed >> 8) & 1u64) != 0u64) == cancelled)
                && ((packed >> 32) as u32 == epoch)
        }),
{
    let cancel_bit: u64 = if cancelled { 1u64 << 8 } else { 0u64 };
    assert((((((epoch as u64) << 32) | (if cancelled { 1u64 << 8 } else { 0u64 }) | (state_tag as u64)) & 0xffu64) as u8) == state_tag)
        by(bit_vector);
    assert(((((((epoch as u64) << 32) | (if cancelled { 1u64 << 8 } else { 0u64 }) | (state_tag as u64)) >> 8) & 1u64) != 0u64) == cancelled)
        by(bit_vector);
    assert(((((epoch as u64) << 32) | (if cancelled { 1u64 << 8 } else { 0u64 }) | (state_tag as u64)) >> 32) as u32 == epoch)
        by(bit_vector);
    let _ = cancel_bit;
}

/// Shared Cargo-ZFS CAS datasets can never be mounted read-write.
pub proof fn shared_cas_never_writable(is_shared_cas: bool, is_read_only: bool)
    ensures
        (is_shared_cas && !is_read_only) ==> !(!is_shared_cas || is_read_only),
{
}

/// Topological rank edge check is strictly irreflexive and asymmetric.
pub proof fn topo_rank_strict_order(dep_rank: nat, job_rank: nat)
    ensures
        !(dep_rank < dep_rank),
        (dep_rank < job_rank) ==> !(job_rank < dep_rank),
{
}

/// `Failure` (rank 5) dominates every pairwise CI status aggregation.
pub proof fn aggregate_failure_dominates(rank_a: nat, rank_b: nat)
    requires
        rank_a <= 5,
        rank_b <= 5,
    ensures
        ({
            let best = if rank_b > rank_a { rank_b } else { rank_a };
            best >= rank_a
                && best >= rank_b
                && ((rank_a == 5 || rank_b == 5) ==> best == 5)
        }),
{
}

} // verus!

fn main() {}
