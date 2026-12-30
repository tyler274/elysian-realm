//! Loom DPOR concurrency tests for `AtomicDfxPartitionState`.

use std::sync::Arc;

use loom::thread;

use crate::state::{AtomicDfxPartitionState, DfxPhase, DfxStateSnapshot};

#[test]
fn loom_concurrent_begin_only_one_wins() {
    loom::model(|| {
        let latch = Arc::new(AtomicDfxPartitionState::new());
        let expected = DfxStateSnapshot {
            phase: DfxPhase::Active,
            decoupled: false,
            epoch: 0,
        };
        let next = DfxStateSnapshot {
            phase: DfxPhase::Isolating,
            decoupled: true,
            epoch: 0,
        };

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_transition(expected, next).is_ok());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.try_transition(expected, next).is_ok());

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();
        assert!(w1 ^ w2, "exactly one thread must acquire Isolating");

        let final_state = latch.load().unwrap();
        assert_eq!(final_state, next);
    });
}

#[test]
fn loom_reader_never_observes_undecoupled_mutation() {
    loom::model(|| {
        let latch = Arc::new(AtomicDfxPartitionState::new());
        let reader_latch = Arc::clone(&latch);

        let writer = thread::spawn(move || {
            let s0 = DfxStateSnapshot {
                phase: DfxPhase::Active,
                decoupled: false,
                epoch: 0,
            };
            let s1 = DfxStateSnapshot {
                phase: DfxPhase::Isolating,
                decoupled: true,
                epoch: 0,
            };
            let s2 = DfxStateSnapshot {
                phase: DfxPhase::Reconfiguring,
                decoupled: true,
                epoch: 0,
            };
            let s3 = DfxStateSnapshot {
                phase: DfxPhase::Committing,
                decoupled: true,
                epoch: 0,
            };
            let s4 = DfxStateSnapshot {
                phase: DfxPhase::Active,
                decoupled: false,
                epoch: 1,
            };
            assert!(latch.try_transition(s0, s1).is_ok());
            assert!(latch.try_transition(s1, s2).is_ok());
            assert!(latch.try_transition(s2, s3).is_ok());
            assert!(latch.try_transition(s3, s4).is_ok());
        });

        let reader = thread::spawn(move || {
            let obs = reader_latch.load().unwrap();
            match obs.phase {
                DfxPhase::Active => assert!(!obs.decoupled),
                DfxPhase::Isolating
                | DfxPhase::Reconfiguring
                | DfxPhase::Committing
                | DfxPhase::Faulted => assert!(obs.decoupled),
            }
        });

        writer.join().unwrap();
        reader.join().unwrap();
    });
}
