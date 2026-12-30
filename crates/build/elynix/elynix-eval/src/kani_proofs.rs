//! Bounded, zero-`kani::assume` CBMC proofs for `elynix-eval`.

use crate::value::{ContextMask, ForceTransition, StepBudget, ThunkLifecycle};

#[kani::proof]
fn kani_thunk_blackhole_rejects_cycle_and_allows_eval() {
    let mut state = ThunkLifecycle::Unevaluated;

    // First force transitions Unevaluated -> Blackhole.
    assert_eq!(state.begin_force(), ForceTransition::Evaluate);
    assert_eq!(state, ThunkLifecycle::Blackhole);

    // Re-entering while blackholed MUST report a cycle without changing state.
    assert_eq!(state.begin_force(), ForceTransition::CycleDetected);
    assert_eq!(state, ThunkLifecycle::Blackhole);

    // Completing evaluation transitions Blackhole -> Evaluated.
    assert!(state.finish_force());
    assert_eq!(state, ThunkLifecycle::Evaluated);

    // Subsequent forces return cached value immediately.
    assert_eq!(state.begin_force(), ForceTransition::AlreadyEvaluated);
    assert!(!state.finish_force());
    assert!(!state.reset_on_error());
}

#[kani::proof]
fn kani_thunk_reset_after_caught_error_allows_retry() {
    let mut state = ThunkLifecycle::Unevaluated;
    assert_eq!(state.begin_force(), ForceTransition::Evaluate);
    assert!(state.reset_on_error());
    assert_eq!(state, ThunkLifecycle::Unevaluated);

    // Non-vacuous witness: retry succeeds cleanly.
    assert_eq!(state.begin_force(), ForceTransition::Evaluate);
    assert!(state.finish_force());
    assert_eq!(state, ThunkLifecycle::Evaluated);
}

#[kani::proof]
fn kani_string_context_mask_propagation_sound() {
    let a = ContextMask::NONE;
    let b_raw: u8 = kani::any();
    let c_raw: u8 = kani::any();
    let m1 = ContextMask::PATH.union(if (b_raw & 1) != 0 {
        ContextMask::DERIVATION
    } else {
        ContextMask::NONE
    });
    let m2 = if (c_raw & 1) != 0 {
        ContextMask::OUTPUT
    } else {
        ContextMask::NONE
    };

    // Identity, monotonicity, commutativity, and preservation.
    let combined = m1.union(m2);
    assert_eq!(a.union(m1), m1);
    assert_eq!(m1.union(m2), m2.union(m1));
    assert!(combined.contains(m1));
    assert!(combined.contains(m2));
    assert!(combined.contains(ContextMask::PATH));
    assert!(!combined.is_empty());
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_step_budget_enforces_limit_and_allows_within_budget() {
    let raw: u8 = kani::any();
    let limit = u64::from(raw & 0x07);
    let mut budget = StepBudget::new(limit);

    for i in 0..8u64 {
        if i < limit {
            assert!(budget.tick());
            assert_eq!(budget.used(), i + 1);
        }
    }

    assert!(!budget.tick());
    assert_eq!(budget.used(), limit);
}
