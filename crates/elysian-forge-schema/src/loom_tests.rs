//! Loom DPOR concurrency proofs for [`crate::reconcile::MirrorFence`].

use loom::sync::Arc;
use loom::thread;

use crate::reconcile::MirrorFence;

#[test]
fn loom_try_claim_epoch_single_winner() {
    loom::model(|| {
        let fence = Arc::new(MirrorFence::new(10));
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let t1 = thread::spawn(move || f1.try_claim_epoch(10));
        let t2 = thread::spawn(move || f2.try_claim_epoch(10));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        match (r1, r2) {
            (Some(11), None) | (None, Some(11)) => {}
            other => panic!("expected exactly one winner claiming epoch 11, got {other:?}"),
        }
        assert_eq!(fence.current_epoch(), 11);
    });
}

#[test]
fn loom_advance_high_water_monotonic_visibility() {
    loom::model(|| {
        let fence = Arc::new(MirrorFence::new(5));
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let t1 = thread::spawn(move || f1.advance_high_water(12));
        let t2 = thread::spawn(move || f2.advance_high_water(8));

        let p1 = t1.join().unwrap();
        let p2 = t2.join().unwrap();

        assert!(p1 >= 5);
        assert!(p2 >= 5);
        assert_eq!(fence.current_epoch(), 12);
    });
}
