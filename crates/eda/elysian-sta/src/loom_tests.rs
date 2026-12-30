//! Loom DPOR concurrency tests for [`AtomicStaJobState`].

use crate::status::{AtomicStaJobState, StaJobPhase};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_sta_single_winner_transition() {
    loom::model(|| {
        let latch = Arc::new(AtomicStaJobState::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.try_transition(StaJobPhase::Parsing));
        let t2 = thread::spawn(move || l2.try_transition(StaJobPhase::Parsing));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let wins = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(wins, 1);
        assert_eq!(latch.load().phase, StaJobPhase::Parsing);
        assert_eq!(latch.load().epoch, 1);
    });
}

#[test]
fn loom_sta_rejected_absorbs_concurrent_verify() {
    loom::model(|| {
        let latch = Arc::new(AtomicStaJobState::new());
        assert!(latch.try_transition(StaJobPhase::Parsing).is_ok());
        assert!(latch.try_transition(StaJobPhase::Analyzing).is_ok());
        assert!(latch.try_transition(StaJobPhase::Verifying).is_ok());

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.try_transition(StaJobPhase::Rejected));
        let t2 = thread::spawn(move || l2.try_transition(StaJobPhase::Verified));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let snap = latch.load();
        if r1.is_ok() {
            // Once Rejected wins (either before or after Verified), it absorbs all future transitions.
            assert_eq!(snap.phase, StaJobPhase::Rejected);
            assert!(latch.try_transition(StaJobPhase::Verified).is_err());
        } else if r2.is_ok() {
            assert_eq!(snap.phase, StaJobPhase::Verified);
        } else {
            panic!("at least one transition must succeed from Verifying");
        }
    });
}

#[test]
fn loom_sta_epoch_monotonic_under_contention() {
    loom::model(|| {
        let latch = Arc::new(AtomicStaJobState::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let a = l1.load().epoch;
            let _ = l1.try_transition(StaJobPhase::Parsing);
            let b = l1.load().epoch;
            assert!(b >= a);
        });
        let t2 = thread::spawn(move || {
            let a = l2.load().epoch;
            let _ = l2.try_transition(StaJobPhase::Failed);
            let b = l2.load().epoch;
            assert!(b >= a);
        });

        t1.join().unwrap();
        t2.join().unwrap();
        let final_snap = latch.load();
        assert!(final_snap.epoch >= 1);
    });
}
