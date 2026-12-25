// Unbounded Verus formal invariants for elysian-forge-git (DAB-1014, DAB-1012).

use vstd::prelude::*;

verus! {

pub spec const VERDICT_ACCEPT: u8 = 0;
pub spec const VERDICT_REJECT_UNSIGNED: u8 = 1;
pub spec const VERDICT_REJECT_MISSING_DCO: u8 = 2;
pub spec const VERDICT_REJECT_NON_FF_PROTECTED: u8 = 3;
pub spec const VERDICT_REJECT_DELETE_PROTECTED: u8 = 4;
pub spec const VERDICT_REJECT_UNTRUSTED_ACTOR: u8 = 5;
pub spec const VERDICT_REJECT_BAD_REF_NAME: u8 = 6;
pub spec const VERDICT_REJECT_BAD_SIGNATURE: u8 = 8;

pub open spec fn evaluate_pre_receive_spec(
    sig_present: bool,
    sig_verified: bool,
    has_dco: bool,
    is_protected: bool,
    is_delete: bool,
    is_fast_forward: bool,
    actor_authorized: bool,
    ref_valid: bool,
) -> u8 {
    if !ref_valid {
        VERDICT_REJECT_BAD_REF_NAME
    } else if !actor_authorized {
        VERDICT_REJECT_UNTRUSTED_ACTOR
    } else if is_protected && is_delete {
        VERDICT_REJECT_DELETE_PROTECTED
    } else if is_protected && !is_fast_forward {
        VERDICT_REJECT_NON_FF_PROTECTED
    } else if !sig_present {
        VERDICT_REJECT_UNSIGNED
    } else if !sig_verified {
        VERDICT_REJECT_BAD_SIGNATURE
    } else if !has_dco {
        VERDICT_REJECT_MISSING_DCO
    } else {
        VERDICT_ACCEPT
    }
}

pub open spec fn next_snapshot_seq_spec(current: nat) -> nat {
    current + 1
}

pub proof fn lemma_accept_requires_all_gates(
    sig_present: bool,
    sig_verified: bool,
    has_dco: bool,
    is_protected: bool,
    is_delete: bool,
    is_fast_forward: bool,
    actor_authorized: bool,
    ref_valid: bool,
)
    ensures
        evaluate_pre_receive_spec(
            sig_present,
            sig_verified,
            has_dco,
            is_protected,
            is_delete,
            is_fast_forward,
            actor_authorized,
            ref_valid,
        ) == VERDICT_ACCEPT ==> (
            ref_valid
                && actor_authorized
                && sig_present
                && sig_verified
                && has_dco
                && (!is_protected || (!is_delete && is_fast_forward))
        ),
{
}

pub proof fn lemma_bad_ref_and_untrusted_actor_rejected_first(
    sig_present: bool,
    sig_verified: bool,
    has_dco: bool,
    is_protected: bool,
    is_delete: bool,
    is_fast_forward: bool,
    actor_authorized: bool,
)
    ensures
        evaluate_pre_receive_spec(
            sig_present,
            sig_verified,
            has_dco,
            is_protected,
            is_delete,
            is_fast_forward,
            actor_authorized,
            false,
        ) == VERDICT_REJECT_BAD_REF_NAME,
        evaluate_pre_receive_spec(
            sig_present,
            sig_verified,
            has_dco,
            is_protected,
            is_delete,
            is_fast_forward,
            false,
            true,
        ) == VERDICT_REJECT_UNTRUSTED_ACTOR,
{
}

pub proof fn lemma_protected_ref_forbids_delete_and_force_push(
    sig_present: bool,
    sig_verified: bool,
    has_dco: bool,
    is_fast_forward: bool,
)
    ensures
        evaluate_pre_receive_spec(
            sig_present,
            sig_verified,
            has_dco,
            true,
            true,
            is_fast_forward,
            true,
            true,
        ) == VERDICT_REJECT_DELETE_PROTECTED,
        evaluate_pre_receive_spec(
            sig_present,
            sig_verified,
            has_dco,
            true,
            false,
            false,
            true,
            true,
        ) == VERDICT_REJECT_NON_FF_PROTECTED,
{
}

pub proof fn lemma_unsigned_bad_sig_and_missing_dco_rejected(
    has_dco: bool,
    is_protected: bool,
    is_delete: bool,
    is_fast_forward: bool,
)
    ensures
        (!is_protected || (!is_delete && is_fast_forward)) ==>
            evaluate_pre_receive_spec(
                false,
                true,
                has_dco,
                is_protected,
                is_delete,
                is_fast_forward,
                true,
                true,
            ) == VERDICT_REJECT_UNSIGNED,
        (!is_protected || (!is_delete && is_fast_forward)) ==>
            evaluate_pre_receive_spec(
                true,
                false,
                has_dco,
                is_protected,
                is_delete,
                is_fast_forward,
                true,
                true,
            ) == VERDICT_REJECT_BAD_SIGNATURE,
        (!is_protected || (!is_delete && is_fast_forward)) ==>
            evaluate_pre_receive_spec(
                true,
                true,
                false,
                is_protected,
                is_delete,
                is_fast_forward,
                true,
                true,
            ) == VERDICT_REJECT_MISSING_DCO,
{
}

pub proof fn lemma_snapshot_seq_strictly_monotonic(current: nat, steps: nat)
    ensures
        next_snapshot_seq_spec(current) > current,
        current + steps >= current,
        steps > 0 ==> current + steps > current,
{
}

fn main() {}

} // verus!
