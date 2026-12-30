// Wave 76 Track 76G (DAB-1402): Clean-room upstream watch invariants.
// Mirrors pure scalar rules from crates/elysian-upstream-watch/src/{model,classify,ratchet}.rs.
// Verify standalone WITHOUT --crate-type=lib.

use vstd::prelude::*;

verus! {

pub spec const MAX_COPIED_SOURCE_LINES: nat = 0;

pub spec const FAMILY_COUNT: nat = 6;
pub spec const KIND_MEMORY_SAFETY: u8 = 0;
pub spec const KIND_LOGIC_DEFECT: u8 = 1;
pub spec const KIND_CONCURRENCY_RACE: u8 = 2;
pub spec const KIND_PERF_IMPROVEMENT: u8 = 3;
pub spec const KIND_OUT_OF_SCOPE: u8 = 4;

pub spec const CLASS_MEMORY_SAFETY_PREVENTED: u8 = 0;
pub spec const CLASS_LOGIC_OR_CONCURRENCY: u8 = 1;
pub spec const CLASS_PERF_CANDIDATE: u8 = 2;
pub spec const CLASS_NOT_APPLICABLE: u8 = 3;

pub open spec fn classify_code_spec(
    kind_code: u8,
    subsystem_present: bool,
    rust_forbid_unsafe: bool,
) -> u8 {
    if !subsystem_present || kind_code == KIND_OUT_OF_SCOPE {
        CLASS_NOT_APPLICABLE
    } else if kind_code == KIND_MEMORY_SAFETY && rust_forbid_unsafe {
        CLASS_MEMORY_SAFETY_PREVENTED
    } else if kind_code == KIND_PERF_IMPROVEMENT {
        CLASS_PERF_CANDIDATE
    } else {
        CLASS_LOGIC_OR_CONCURRENCY
    }
}

pub open spec fn license_boundary_ok(copied_source_lines: nat) -> bool {
    copied_source_lines <= MAX_COPIED_SOURCE_LINES
}

pub open spec fn is_ratchet_step_valid_spec(
    prev_open_logic: u64,
    next_open_logic: u64,
    prev_verified: u64,
    next_verified: u64,
    prev_prevented: u64,
    next_prevented: u64,
    next_unclassified: u64,
) -> bool {
    next_unclassified == 0
        && next_open_logic <= prev_open_logic
        && next_verified >= prev_verified
        && next_prevented >= prev_prevented
}

proof fn lemma_classify_bounded(kind_code: u8, present: bool, forbid_unsafe: bool)
    ensures
        classify_code_spec(kind_code, present, forbid_unsafe) <= CLASS_NOT_APPLICABLE,
{
}

proof fn lemma_classify_absent_subsystem_na(kind_code: u8, forbid_unsafe: bool)
    ensures
        classify_code_spec(kind_code, false, forbid_unsafe) == CLASS_NOT_APPLICABLE,
{
}

proof fn lemma_classify_out_of_scope_na(present: bool, forbid_unsafe: bool)
    ensures
        classify_code_spec(KIND_OUT_OF_SCOPE, present, forbid_unsafe) == CLASS_NOT_APPLICABLE,
{
}

proof fn lemma_classify_memory_safety_prevented()
    ensures
        classify_code_spec(KIND_MEMORY_SAFETY, true, true) == CLASS_MEMORY_SAFETY_PREVENTED,
{
}

proof fn lemma_classify_memory_safety_without_forbid_unsafe_is_logic()
    ensures
        classify_code_spec(KIND_MEMORY_SAFETY, true, false) == CLASS_LOGIC_OR_CONCURRENCY,
{
}

proof fn lemma_classify_perf_candidate(forbid_unsafe: bool)
    ensures
        classify_code_spec(KIND_PERF_IMPROVEMENT, true, forbid_unsafe) == CLASS_PERF_CANDIDATE,
{
}

proof fn lemma_classify_logic_and_concurrency_relevant(forbid_unsafe: bool)
    ensures
        classify_code_spec(KIND_LOGIC_DEFECT, true, forbid_unsafe) == CLASS_LOGIC_OR_CONCURRENCY,
        classify_code_spec(KIND_CONCURRENCY_RACE, true, forbid_unsafe) == CLASS_LOGIC_OR_CONCURRENCY,
{
}

proof fn lemma_classify_deterministic(kind_code: u8, present: bool, forbid_unsafe: bool)
    ensures
        classify_code_spec(kind_code, present, forbid_unsafe)
            == classify_code_spec(kind_code, present, forbid_unsafe),
{
}

proof fn lemma_all_four_classes_reachable()
    ensures
        classify_code_spec(KIND_MEMORY_SAFETY, true, true) == CLASS_MEMORY_SAFETY_PREVENTED,
        classify_code_spec(KIND_LOGIC_DEFECT, true, true) == CLASS_LOGIC_OR_CONCURRENCY,
        classify_code_spec(KIND_PERF_IMPROVEMENT, true, true) == CLASS_PERF_CANDIDATE,
        classify_code_spec(KIND_OUT_OF_SCOPE, true, true) == CLASS_NOT_APPLICABLE,
{
}

proof fn lemma_copied_source_lines_strictly_zero(copied: nat)
    ensures
        license_boundary_ok(copied) <==> copied == 0,
        license_boundary_ok(0),
        !license_boundary_ok(1),
{
}

proof fn lemma_family_and_kind_bounds()
    ensures
        FAMILY_COUNT == 6,
        KIND_OUT_OF_SCOPE == 4,
        CLASS_NOT_APPLICABLE == 3,
{
}

proof fn lemma_ratchet_reflexive(open_logic: u64, verified: u64, prevented: u64)
    ensures
        is_ratchet_step_valid_spec(
            open_logic,
            open_logic,
            verified,
            verified,
            prevented,
            prevented,
            0,
        ),
{
}

proof fn lemma_ratchet_transitive(
    a_open: u64,
    b_open: u64,
    c_open: u64,
    a_ver: u64,
    b_ver: u64,
    c_ver: u64,
    a_prev: u64,
    b_prev: u64,
    c_prev: u64,
)
    requires
        is_ratchet_step_valid_spec(a_open, b_open, a_ver, b_ver, a_prev, b_prev, 0),
        is_ratchet_step_valid_spec(b_open, c_open, b_ver, c_ver, b_prev, c_prev, 0),
    ensures
        is_ratchet_step_valid_spec(a_open, c_open, a_ver, c_ver, a_prev, c_prev, 0),
{
}

proof fn lemma_ratchet_rejects_unclassified(
    prev_open: u64,
    next_open: u64,
    prev_ver: u64,
    next_ver: u64,
    prev_prev: u64,
    next_prev: u64,
    unclassified: u64,
)
    requires
        unclassified > 0,
    ensures
        !is_ratchet_step_valid_spec(
            prev_open,
            next_open,
            prev_ver,
            next_ver,
            prev_prev,
            next_prev,
            unclassified,
        ),
{
}

proof fn lemma_ratchet_rejects_open_logic_growth(
    prev_open: u64,
    next_open: u64,
    ver: u64,
    prev: u64,
)
    requires
        next_open > prev_open,
    ensures
        !is_ratchet_step_valid_spec(prev_open, next_open, ver, ver, prev, prev, 0),
{
}

proof fn lemma_ratchet_rejects_verified_drop(
    open_logic: u64,
    prev_ver: u64,
    next_ver: u64,
    prev: u64,
)
    requires
        next_ver < prev_ver,
    ensures
        !is_ratchet_step_valid_spec(open_logic, open_logic, prev_ver, next_ver, prev, prev, 0),
{
}

proof fn lemma_ratchet_rejects_prevented_drop(
    open_logic: u64,
    ver: u64,
    prev_prev: u64,
    next_prev: u64,
)
    requires
        next_prev < prev_prev,
    ensures
        !is_ratchet_step_valid_spec(open_logic, open_logic, ver, ver, prev_prev, next_prev, 0),
{
}

proof fn lemma_ratchet_non_vacuity_valid_and_invalid()
    ensures
        is_ratchet_step_valid_spec(5, 4, 10, 12, 20, 22, 0),
        !is_ratchet_step_valid_spec(5, 6, 10, 12, 20, 22, 0),
        !is_ratchet_step_valid_spec(5, 4, 10, 12, 20, 22, 1),
{
}

} // verus!

fn main() {}
