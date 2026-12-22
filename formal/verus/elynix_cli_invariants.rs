//! Unbounded Verus invariants for `elynix-cli` (`DAB-746`, `Refs DAB-759`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod elynix_cli_invariants {
    use vstd::prelude::*;

    pub const MAX_JOBS: usize = 64;
    pub const MAX_ARG_LEN: usize = 4096;

    pub const JOB_PENDING: u8 = 0;
    pub const JOB_RUNNING: u8 = 1;
    pub const JOB_DONE: u8 = 2;
    pub const JOB_FAILED: u8 = 3;

    pub open spec fn is_valid_job_count(jobs: usize) -> bool {
        1 <= jobs && jobs <= MAX_JOBS
    }

    pub open spec fn is_safe_arg_byte(b: u8) -> bool {
        b >= 0x20 && b != 0x7f
    }

    pub open spec fn is_valid_cli_arg(s: Seq<u8>) -> bool {
        1 <= s.len() && s.len() <= MAX_ARG_LEN && forall|i: int| #![trigger s[i]] 0 <= i < s.len() ==> is_safe_arg_byte(s[i])
    }

    pub open spec fn has_dotdot_at(s: Seq<u8>, start: int, end: int) -> bool {
        0 <= start && start <= end && end <= s.len()
            && (start == 0 || s[start - 1] == b'/')
            && (end == s.len() || s[end] == b'/')
            && end - start == 2
            && s[start] == b'.'
            && s[start + 1] == b'.'
    }

    pub open spec fn is_valid_nixos_root(s: Seq<u8>) -> bool {
        is_valid_cli_arg(s)
            && s[0] == b'/'
            && forall|i: int, j: int| !has_dotdot_at(s, i, j)
    }

    pub open spec fn is_valid_flake_ref(s: Seq<u8>) -> bool {
        is_valid_cli_arg(s) && s[0] != b'-'
    }

    pub open spec fn is_valid_job_state(st: u8) -> bool {
        st == JOB_PENDING || st == JOB_RUNNING || st == JOB_DONE || st == JOB_FAILED
    }

    pub open spec fn is_terminal_job_state(st: u8) -> bool {
        st == JOB_DONE || st == JOB_FAILED
    }

    pub open spec fn valid_job_transition(from: u8, to: u8) -> bool {
        (from == JOB_PENDING && to == JOB_RUNNING)
            || (from == JOB_RUNNING && (to == JOB_DONE || to == JOB_FAILED))
    }

    pub open spec fn argv0_tail_no_slash(s: Seq<u8>, start: int) -> bool {
        0 <= start && start <= s.len() && forall|i: int| start <= i < s.len() ==> s[i] != b'/'
    }

    pub proof fn lemma_jobs_bounds_sound(jobs: usize)
        ensures
            is_valid_job_count(jobs) <==> (jobs >= 1 && jobs <= 64),
            !is_valid_job_count(0),
            !is_valid_job_count(65),
    {
    }

    pub proof fn lemma_cli_arg_forbids_nul_and_ctl(s: Seq<u8>, idx: int)
        requires
            is_valid_cli_arg(s),
            0 <= idx < s.len(),
        ensures
            s[idx] != 0u8,
            s[idx] >= 0x20u8,
            s[idx] != 0x7fu8,
            s.len() <= MAX_ARG_LEN,
    {
    }

    pub proof fn lemma_nixos_root_absolute_and_no_traversal(s: Seq<u8>, i: int, j: int)
        requires
            is_valid_nixos_root(s),
        ensures
            s.len() >= 1,
            s[0] == b'/',
            !has_dotdot_at(s, i, j),
    {
    }

    pub proof fn lemma_flake_ref_blocks_flag_injection(s: Seq<u8>)
        requires
            is_valid_flake_ref(s),
        ensures
            s.len() >= 1,
            s[0] != b'-',
            s[0] >= 0x20u8,
    {
    }

    pub proof fn lemma_job_terminal_states_absorbing(from: u8, to: u8)
        requires
            is_terminal_job_state(from),
        ensures
            !valid_job_transition(from, to),
    {
    }

    pub proof fn lemma_job_single_claim_excludes_reclaim()
        ensures
            valid_job_transition(JOB_PENDING, JOB_RUNNING),
            !valid_job_transition(JOB_RUNNING, JOB_RUNNING),
            !valid_job_transition(JOB_DONE, JOB_RUNNING),
            !valid_job_transition(JOB_FAILED, JOB_RUNNING),
            !valid_job_transition(JOB_PENDING, JOB_DONE),
            !valid_job_transition(JOB_PENDING, JOB_FAILED),
    {
    }

    pub proof fn lemma_job_summary_conservation(
        pending: nat,
        running: nat,
        done: nat,
        failed: nat,
        n: nat,
    )
        requires
            pending + running + done + failed == n,
            pending >= 1,
        ensures
            (pending - 1) + (running + 1) + done + failed == n,
    {
    }

    pub proof fn lemma_job_completion_conservation(
        pending: nat,
        running: nat,
        done: nat,
        failed: nat,
        n: nat,
        ok: bool,
    )
        requires
            pending + running + done + failed == n,
            running >= 1,
        ensures
            ok ==> pending + (running - 1) + (done + 1) + failed == n,
            !ok ==> pending + (running - 1) + done + (failed + 1) == n,
    {
    }

    pub proof fn lemma_argv0_basename_bounds(s: Seq<u8>, start: int)
        requires
            argv0_tail_no_slash(s, start),
        ensures
            s.subrange(start, s.len() as int).len() <= s.len(),
            forall|k: int| 0 <= k < s.subrange(start, s.len() as int).len() ==> s.subrange(start, s.len() as int)[k] != b'/',
    {
    }

    pub proof fn lemma_exit_code_totality(code: u8)
        requires
            code <= 5,
        ensures
            code == 0 || code == 1 || code == 2 || code == 3 || code == 4 || code == 5,
    {
    }
}

fn main() {}

} // verus!
