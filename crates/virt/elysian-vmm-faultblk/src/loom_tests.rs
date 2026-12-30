//! Loom DPOR concurrency proofs for [`AtomicFaultBlkState`].

use loom::sync::Arc;
use loom::thread;

use crate::state::{AtomicFaultBlkState, FaultBlkPhase};

#[test]
fn loom_budget_never_exceeded_under_race() {
    loom::model(|| {
        let state = Arc::new(AtomicFaultBlkState::new(1));
        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let t1 = thread::spawn(move || s1.try_consume_fault(0).is_ok());
        let t2 = thread::spawn(move || s2.try_consume_fault(0).is_ok());
        let r1 = t1.join().expect("t1");
        let r2 = t2.join().expect("t2");
        assert_eq!((r1 as u8) + (r2 as u8), 1);
        assert_eq!(state.snapshot().2, 1);
    });
}

#[test]
fn loom_abort_is_strictly_absorbing() {
    loom::model(|| {
        let state = Arc::new(AtomicFaultBlkState::new(4));
        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let t1 = thread::spawn(move || {
            let _ = s1.abort();
        });
        let t2 = thread::spawn(move || {
            let _ = s2.try_consume_fault(0);
        });
        t1.join().expect("t1");
        t2.join().expect("t2");
        assert_eq!(state.snapshot().0, FaultBlkPhase::Aborted);
        assert!(state.try_consume_fault(0).is_err());
        assert!(state.resume_after_cut().is_err());
    });
}

#[test]
fn loom_cut_blocks_concurrent_consume() {
    loom::model(|| {
        let state = Arc::new(AtomicFaultBlkState::new(2));
        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let t1 = thread::spawn(move || s1.trigger_power_cut(0));
        let t2 = thread::spawn(move || s2.try_consume_fault(0));
        t1.join().expect("t1").expect("cut ok");
        let _ = t2.join().expect("t2");
        assert_eq!(state.snapshot().0, FaultBlkPhase::Cut);
        assert!(state.try_consume_fault(0).is_err());
    });
}
