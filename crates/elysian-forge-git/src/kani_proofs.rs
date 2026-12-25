//! Zero-`kani::assume` bounded model-checking proofs for `elysian-forge-git`.

use crate::policy::{
    VERDICT_ACCEPT, VERDICT_REJECT_BAD_REF_NAME, VERDICT_REJECT_BAD_SIGNATURE,
    VERDICT_REJECT_DELETE_PROTECTED, VERDICT_REJECT_MISSING_DCO, VERDICT_REJECT_NON_FF_PROTECTED,
    VERDICT_REJECT_UNSIGNED, VERDICT_REJECT_UNTRUSTED_ACTOR, evaluate_pre_receive_raw,
    next_snapshot_seq,
};

#[kani::proof]
fn kani_accept_requires_all_security_gates() {
    let sig_present: bool = kani::any();
    let sig_verified: bool = kani::any();
    let has_dco: bool = kani::any();
    let is_protected: bool = kani::any();
    let is_delete: bool = kani::any();
    let is_fast_forward: bool = kani::any();
    let actor_authorized: bool = kani::any();
    let ref_valid: bool = kani::any();

    let verdict = evaluate_pre_receive_raw(
        sig_present,
        sig_verified,
        has_dco,
        is_protected,
        is_delete,
        is_fast_forward,
        actor_authorized,
        ref_valid,
    );
    if verdict == VERDICT_ACCEPT {
        assert!(ref_valid);
        assert!(actor_authorized);
        assert!(sig_present);
        assert!(sig_verified);
        assert!(has_dco);
        if is_protected {
            assert!(!is_delete);
            assert!(is_fast_forward);
        }
    }
}

#[kani::proof]
fn kani_unsigned_bad_sig_and_missing_dco_always_rejected() {
    let has_dco: bool = kani::any();
    let is_protected: bool = kani::any();
    let is_delete: bool = kani::any();
    let is_fast_forward: bool = kani::any();

    let v_unsigned = evaluate_pre_receive_raw(
        false,
        true,
        has_dco,
        is_protected,
        is_delete,
        is_fast_forward,
        true,
        true,
    );
    if !is_protected || (!is_delete && is_fast_forward) {
        assert!(v_unsigned == VERDICT_REJECT_UNSIGNED);
    }

    let v_bad_sig = evaluate_pre_receive_raw(
        true,
        false,
        has_dco,
        is_protected,
        is_delete,
        is_fast_forward,
        true,
        true,
    );
    if !is_protected || (!is_delete && is_fast_forward) {
        assert!(v_bad_sig == VERDICT_REJECT_BAD_SIGNATURE);
    }

    let v_no_dco = evaluate_pre_receive_raw(
        true,
        true,
        false,
        is_protected,
        is_delete,
        is_fast_forward,
        true,
        true,
    );
    if !is_protected || (!is_delete && is_fast_forward) {
        assert!(v_no_dco == VERDICT_REJECT_MISSING_DCO);
    }
}

#[kani::proof]
fn kani_protected_branch_blocks_delete_and_force_push() {
    let sig_present: bool = kani::any();
    let sig_verified: bool = kani::any();
    let has_dco: bool = kani::any();
    let is_fast_forward: bool = kani::any();

    let v_del = evaluate_pre_receive_raw(
        sig_present,
        sig_verified,
        has_dco,
        true,
        true,
        is_fast_forward,
        true,
        true,
    );
    assert!(v_del == VERDICT_REJECT_DELETE_PROTECTED);

    let v_ff = evaluate_pre_receive_raw(
        sig_present,
        sig_verified,
        has_dco,
        true,
        false,
        false,
        true,
        true,
    );
    assert!(v_ff == VERDICT_REJECT_NON_FF_PROTECTED);
}

#[kani::proof]
fn kani_invalid_ref_and_untrusted_actor_fail_closed_first() {
    let sig_present: bool = kani::any();
    let sig_verified: bool = kani::any();
    let has_dco: bool = kani::any();
    let is_protected: bool = kani::any();
    let is_delete: bool = kani::any();
    let is_fast_forward: bool = kani::any();
    let actor_authorized: bool = kani::any();

    let v_ref = evaluate_pre_receive_raw(
        sig_present,
        sig_verified,
        has_dco,
        is_protected,
        is_delete,
        is_fast_forward,
        actor_authorized,
        false,
    );
    assert!(v_ref == VERDICT_REJECT_BAD_REF_NAME);

    let v_actor = evaluate_pre_receive_raw(
        sig_present,
        sig_verified,
        has_dco,
        is_protected,
        is_delete,
        is_fast_forward,
        false,
        true,
    );
    assert!(v_actor == VERDICT_REJECT_UNTRUSTED_ACTOR);
}

#[kani::proof]
fn kani_next_snapshot_seq_monotonic_no_overflow() {
    let current: u64 = kani::any();
    match next_snapshot_seq(current) {
        Some(next) => {
            assert!(next == current + 1 && next > current);
        }
        None => {
            assert!(current == u64::MAX);
        }
    }
}
