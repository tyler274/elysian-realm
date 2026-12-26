// Standalone Verus model for elysian-hw-formal (DAB-1440, M25.4).
// Proves CDCL/BMC/PDR/LEC bounds, witness-verification soundness,
// identifier-sanitization safety, and fail-closed absorbing latch dominance.

use vstd::prelude::*;

verus! {

pub const MAX_VARS: usize = 256;
pub const MAX_CLAUSES: usize = 2048;
pub const MAX_LEARNED_CLAUSES: usize = 512;
pub const MAX_CONFLICTS: u32 = 4096;
pub const MAX_EXPR_NODES: usize = 1024;
pub const MAX_BMC_DEPTH: u32 = 64;
pub const MAX_PDR_FRAMES: usize = 32;
pub const MAX_OBLIGATIONS: usize = 256;
pub const MAX_EXPORT_IDENT_BYTES: usize = 64;

pub open spec fn lit_var_spec(code: nat) -> nat {
    code / 2
}

pub open spec fn lit_is_neg_spec(code: nat) -> bool {
    (code % 2) == 1
}

pub open spec fn lit_not_spec(code: nat) -> nat {
    if lit_is_neg_spec(code) {
        (code - 1) as nat
    } else {
        code + 1
    }
}

pub open spec fn outcome_rank_spec(tag: nat) -> nat {
    if tag == 0 {
        0 // Pending
    } else if tag == 1 {
        1 // Proved
    } else if tag == 2 {
        3 // Refuted dominates ResourceLimit and Proved
    } else {
        2 // ResourceLimit dominates Proved
    }
}

pub open spec fn latch_record_spec(cur: nat, next: nat) -> nat {
    if outcome_rank_spec(next) > outcome_rank_spec(cur) {
        next
    } else {
        cur
    }
}

pub open spec fn bmc_verdict_sound_spec(
    within_limits: bool,
    sat_witness_ok: bool,
    unsat_all_depths: bool,
) -> nat {
    if !within_limits {
        3 // UnknownLimit
    } else if sat_witness_ok {
        2 // Counterexample (verified)
    } else if unsat_all_depths {
        1 // SafeUpTo
    } else {
        3 // UnknownLimit
    }
}

pub open spec fn pdr_inductive_spec(
    init_holds: bool,
    consecution_holds: bool,
    safety_holds: bool,
) -> bool {
    init_holds && consecution_holds && safety_holds
}

pub open spec fn lec_equiv_spec(
    base_unsat: bool,
    inductive_step_unsat: bool,
) -> bool {
    base_unsat && inductive_step_unsat
}

pub open spec fn export_ident_safe_spec(
    len: nat,
    ascii_ident: bool,
    reserved_word: bool,
) -> bool {
    len > 0 && len <= (MAX_EXPORT_IDENT_BYTES as nat) && ascii_ident && !reserved_word
}

pub proof fn lit_double_negation_involution(code: nat)
    ensures
        lit_not_spec(lit_not_spec(code)) == code,
        lit_var_spec(lit_not_spec(code)) == lit_var_spec(code),
{
}

pub proof fn lit_polarity_flips(code: nat)
    ensures
        lit_is_neg_spec(lit_not_spec(code)) == !lit_is_neg_spec(code),
{
}

pub proof fn outcome_refuted_dominates_all(other: nat)
    ensures
        outcome_rank_spec(2) >= outcome_rank_spec(other),
        latch_record_spec(2, other) == 2,
{
}

pub proof fn outcome_limit_dominates_proved()
    ensures
        outcome_rank_spec(3) > outcome_rank_spec(1),
        latch_record_spec(1, 3) == 3,
        latch_record_spec(3, 1) == 3,
{
}

pub proof fn latch_record_monotonic(cur: nat, next: nat)
    ensures
        outcome_rank_spec(latch_record_spec(cur, next)) >= outcome_rank_spec(cur),
{
}

pub proof fn latch_record_idempotent(cur: nat)
    ensures
        latch_record_spec(cur, cur) == cur,
{
}

pub proof fn bmc_over_limit_fails_closed(sat_ok: bool, unsat_all: bool)
    ensures
        bmc_verdict_sound_spec(false, sat_ok, unsat_all) == 3,
{
}

pub proof fn bmc_unverified_sat_fails_closed(unsat_all: bool)
    requires
        !unsat_all,
    ensures
        bmc_verdict_sound_spec(true, false, unsat_all) == 3,
{
}

pub proof fn pdr_requires_all_three_checks(init_ok: bool, step_ok: bool, safe_ok: bool)
    requires
        pdr_inductive_spec(init_ok, step_ok, safe_ok),
    ensures
        init_ok && step_ok && safe_ok,
{
}

pub proof fn pdr_missing_any_check_rejected(init_ok: bool, step_ok: bool, safe_ok: bool)
    requires
        !init_ok || !step_ok || !safe_ok,
    ensures
        !pdr_inductive_spec(init_ok, step_ok, safe_ok),
{
}

pub proof fn lec_kinduction_requires_base_and_step(base_ok: bool, step_ok: bool)
    ensures
        lec_equiv_spec(base_ok, step_ok) ==> (base_ok && step_ok),
        !base_ok ==> !lec_equiv_spec(base_ok, step_ok),
        !step_ok ==> !lec_equiv_spec(base_ok, step_ok),
{
}

pub proof fn export_rejects_empty_overflow_and_reserved(len: nat, ascii_ok: bool)
    ensures
        !export_ident_safe_spec(0, ascii_ok, false),
        !export_ident_safe_spec((MAX_EXPORT_IDENT_BYTES as nat) + 1, ascii_ok, false),
        !export_ident_safe_spec(len, ascii_ok, true),
        !export_ident_safe_spec(len, false, false),
{
}

pub proof fn solver_bounds_consistent()
    ensures
        (MAX_VARS as nat) > 0,
        (MAX_CLAUSES as nat) >= (MAX_LEARNED_CLAUSES as nat),
        (MAX_CONFLICTS as nat) >= (MAX_CLAUSES as nat),
        (MAX_EXPR_NODES as nat) >= (MAX_VARS as nat),
        (MAX_BMC_DEPTH as nat) >= (MAX_PDR_FRAMES as nat),
        (MAX_OBLIGATIONS as nat) >= (MAX_PDR_FRAMES as nat),
{
}

} // verus!

fn main() {}
