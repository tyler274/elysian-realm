// Standalone Verus model for Wave 94 Track 94A (`DAB-1647`):
// L1 self-hosted CI runner isolation limits, mount policy, and absorbing
// revocation latch invariants.

use vstd::prelude::*;

verus! {

pub const MAX_CONCURRENT_JOBS: u16 = 8;
pub const MAX_JOB_TIMEOUT_SECS: u32 = 7200;
pub const MAX_JOB_ID_LEN: usize = 64;
pub const MAX_PATH_LEN: usize = 256;
pub const MAX_JOB_MOUNTS: usize = 16;

pub open spec fn valid_limits(conc: u16, timeout_secs: u32) -> bool {
    conc >= 1 && conc <= MAX_CONCURRENT_JOBS
        && timeout_secs >= 1 && timeout_secs <= MAX_JOB_TIMEOUT_SECS
}

pub proof fn lemma_limits_bounds(conc: u16, timeout_secs: u32)
    requires
        valid_limits(conc, timeout_secs),
    ensures
        conc >= 1u16,
        conc <= 8u16,
        timeout_secs >= 1u32,
        timeout_secs <= 7200u32,
{
}

pub proof fn lemma_mount_cap(count: usize)
    requires
        count <= MAX_JOB_MOUNTS,
    ensures
        count <= 16usize,
{
}

pub proof fn lemma_id_and_path_caps(id_len: usize, path_len: usize)
    requires
        id_len >= 1usize,
        id_len <= MAX_JOB_ID_LEN,
        path_len >= 1usize,
        path_len <= MAX_PATH_LEN,
    ensures
        id_len <= 64usize,
        path_len <= 256usize,
{
}

pub proof fn lemma_ro_cache_invariant(is_ro_required: bool, is_ro_mode: bool)
    requires
        !is_ro_required || is_ro_mode,
    ensures
        !(is_ro_required && !is_ro_mode),
{
}

pub proof fn lemma_absorbing_job_revocation(word: u64)
    requires
        (word & 2u64) != 0u64,
    ensures
        (((word & !1u64) | 2u64) & 2u64) != 0u64,
        (((word & !1u64) | 2u64) & 1u64) == 0u64,
{
    assert((((word & !1u64) | 2u64) & 2u64) != 0u64) by (bit_vector);
    assert((((word & !1u64) | 2u64) & 1u64) == 0u64) by (bit_vector);
}

fn main() {}

} // verus!
