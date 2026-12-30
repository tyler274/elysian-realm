//! Loom DPOR concurrency proofs for [`crate::ratchet::AtomicWatchState`].

use loom::sync::Arc;
use loom::thread;

use crate::classify::Classification;
use crate::ratchet::AtomicWatchState;

#[test]
fn loom_concurrent_record_no_lost_updates_and_causal_visibility() {
    loom::model(|| {
        let state = Arc::new(AtomicWatchState::new());

        let s1 = Arc::clone(&state);
        let t1 = thread::spawn(move || {
            s1.record(Classification::MemorySafetyPrevented);
        });

        let s2 = Arc::clone(&state);
        let t2 = thread::spawn(move || {
            s2.record(Classification::LogicOrConcurrencyRelevant);
        });

        // Reader observes transitive bucket visibility whenever total == 2.
        let snap = state.snapshot();
        if snap.ingested_total == 2 {
            assert_eq!(snap.memory_safety_prevented, 1);
            assert_eq!(snap.logic_or_concurrency, 1);
        } else {
            assert!(snap.ingested_total <= 2);
        }

        t1.join().expect("writer 1");
        t2.join().expect("writer 2");

        let final_snap = state.snapshot();
        assert_eq!(final_snap.ingested_total, 2);
        assert_eq!(final_snap.memory_safety_prevented, 1);
        assert_eq!(final_snap.logic_or_concurrency, 1);
        assert_eq!(final_snap.perf_candidate, 0);
        assert_eq!(final_snap.not_applicable, 0);
    });
}

#[test]
fn loom_concurrent_mixed_classes_exact_sum() {
    loom::model(|| {
        let state = Arc::new(AtomicWatchState::new());

        let s1 = Arc::clone(&state);
        let t1 = thread::spawn(move || {
            s1.record(Classification::PerfOptimizationCandidate);
        });

        let s2 = Arc::clone(&state);
        let t2 = thread::spawn(move || {
            s2.record(Classification::NotApplicable);
        });

        t1.join().expect("writer 1");
        t2.join().expect("writer 2");

        let final_snap = state.snapshot();
        let sum = final_snap.memory_safety_prevented
            + final_snap.logic_or_concurrency
            + final_snap.perf_candidate
            + final_snap.not_applicable;
        assert_eq!(final_snap.ingested_total, 2);
        assert_eq!(sum, final_snap.ingested_total);
        assert_eq!(final_snap.perf_candidate, 1);
        assert_eq!(final_snap.not_applicable, 1);
    });
}
