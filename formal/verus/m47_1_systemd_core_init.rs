// Standalone Verus formal specification for M47.1 (DAB-2001):
// Pure-safe `elysian-systemd-core` and `elysian-init` bounds, state-machine
// transition safety, exponential restart backoff cap, `StartLimit` burst
// enforcement, and bounded `FDSTORE` / `LISTEN_FDS` invariants.

use vstd::prelude::*;

verus! {

pub const MAX_UNIT_FILE_BYTES: usize = 65_536;
pub const MAX_DROPIN_FILES: usize = 64;
pub const MAX_DROPIN_TOTAL_BYTES: usize = 131_072;
pub const MAX_UNITS: usize = 1_024;
pub const MAX_FDSTORE: usize = 64;
pub const MAX_LISTEN_FDS: usize = 64;
pub const MAX_RESTART_BURST: u32 = 100;
pub const MAX_BACKOFF_MS: u64 = 300_000;

pub open spec fn spec_backoff_cap(raw_delay: u64) -> u64 {
    if raw_delay <= MAX_BACKOFF_MS { raw_delay } else { MAX_BACKOFF_MS }
}

pub open spec fn spec_fdstore_can_insert(current_len: usize, already_present: bool) -> bool {
    already_present || current_len < MAX_FDSTORE
}

pub open spec fn spec_fdstore_next_len(current_len: usize, already_present: bool) -> usize {
    if already_present {
        current_len
    } else if current_len < MAX_FDSTORE {
        (current_len + 1) as usize
    } else {
        current_len
    }
}

pub open spec fn spec_burst_allowed(window_starts: usize, burst_limit: usize) -> bool {
    burst_limit == 0 || window_starts < burst_limit
}

pub open spec fn spec_job_is_terminal(state_id: u8) -> bool {
    state_id == 2u8 || state_id == 3u8 || state_id == 4u8
}

pub open spec fn spec_job_transition_ok(from: u8, to: u8) -> bool {
    !spec_job_is_terminal(from)
        && ((from == 0u8 && (to == 1u8 || to == 4u8))
            || (from == 1u8 && (to == 2u8 || to == 3u8 || to == 4u8)))
}

pub open spec fn spec_dropin_count_ok(count: usize) -> bool {
    count <= MAX_DROPIN_FILES
}

pub open spec fn spec_listen_fds_ok(count: usize) -> bool {
    count <= MAX_LISTEN_FDS
}

pub proof fn lemma_backoff_cap_bounded(raw_delay: u64)
    ensures
        spec_backoff_cap(raw_delay) <= MAX_BACKOFF_MS,
        spec_backoff_cap(raw_delay) <= raw_delay,
{
}

pub proof fn lemma_backoff_cap_monotone(a: u64, b: u64)
    requires
        a <= b,
    ensures
        spec_backoff_cap(a) <= spec_backoff_cap(b),
{
}

pub proof fn lemma_fdstore_cap_preserved(current_len: usize, already_present: bool)
    requires
        current_len <= MAX_FDSTORE,
    ensures
        spec_fdstore_next_len(current_len, already_present) <= MAX_FDSTORE,
{
}

pub proof fn lemma_fdstore_full_rejects_new()
    ensures
        !spec_fdstore_can_insert(MAX_FDSTORE, false),
        spec_fdstore_can_insert(MAX_FDSTORE, true),
{
}

pub proof fn lemma_burst_limit_blocks_excess(window_starts: usize, burst_limit: usize)
    requires
        burst_limit > 0,
        window_starts >= burst_limit,
    ensures
        !spec_burst_allowed(window_starts, burst_limit),
{
}

pub proof fn lemma_job_terminal_has_no_outgoing(from: u8, to: u8)
    requires
        spec_job_is_terminal(from),
    ensures
        !spec_job_transition_ok(from, to),
{
}

pub proof fn lemma_job_done_only_from_running(from: u8)
    requires
        spec_job_transition_ok(from, 2u8),
    ensures
        from == 1u8,
{
}

pub proof fn lemma_dropin_and_listen_bounds_positive()
    ensures
        spec_dropin_count_ok(0),
        spec_dropin_count_ok(MAX_DROPIN_FILES),
        !spec_dropin_count_ok((MAX_DROPIN_FILES + 1) as usize),
        spec_listen_fds_ok(0),
        spec_listen_fds_ok(MAX_LISTEN_FDS),
        !spec_listen_fds_ok((MAX_LISTEN_FDS + 1) as usize),
{
}

fn main() {}

} // verus!
