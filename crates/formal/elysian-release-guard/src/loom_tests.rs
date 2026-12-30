//! Loom DPOR concurrency tests for [`AtomicReleaseGateLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::{AtomicReleaseGateLatch, GateError, GatePhase};

#[test]
fn loom_latch_concurrent_pass_and_fail_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicReleaseGateLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.advance(GatePhase::Init, GatePhase::Checking);
            let _ = l1.advance(GatePhase::Checking, GatePhase::Passed);
            l1.advance(GatePhase::Passed, GatePhase::Published)
        });
        let t2 = thread::spawn(move || l2.latch_fail());

        let pub_res = t1.join().unwrap();
        let fail_res = t2.join().unwrap();
        let snap = latch.snapshot();

        // Fail and Published are strictly mutually exclusive.
        if pub_res.is_ok() {
            assert_eq!(snap.phase, GatePhase::Published);
            assert!(!snap.failed);
            assert_eq!(fail_res, Err(GateError::InvalidTransition));
        } else {
            assert!(fail_res.is_ok());
            assert!(snap.failed);
            assert_ne!(snap.phase, GatePhase::Published);
        }
    });
}

#[test]
fn loom_latch_double_publish_rejected() {
    loom::model(|| {
        let latch = Arc::new(AtomicReleaseGateLatch::new());
        let _ = latch.advance(GatePhase::Init, GatePhase::Checking).unwrap();
        let _ = latch
            .advance(GatePhase::Checking, GatePhase::Passed)
            .unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.advance(GatePhase::Passed, GatePhase::Published));
        let t2 = thread::spawn(move || l2.advance(GatePhase::Passed, GatePhase::Published));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(latch.snapshot().phase, GatePhase::Published);
    });
}

#[test]
fn loom_latch_monotonic_epoch_and_no_skip() {
    loom::model(|| {
        let latch = Arc::new(AtomicReleaseGateLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.advance(GatePhase::Init, GatePhase::Passed));
        let t2 = thread::spawn(move || l2.advance(GatePhase::Init, GatePhase::Checking));

        assert_eq!(t1.join().unwrap(), Err(GateError::InvalidTransition));
        assert!(t2.join().unwrap().is_ok());
        let snap = latch.snapshot();
        assert_eq!(snap.phase, GatePhase::Checking);
        assert!(snap.epoch >= 1);
    });
}
