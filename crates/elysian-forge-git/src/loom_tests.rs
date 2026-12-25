//! Loom DPOR concurrency proofs for [`crate::policy::PushUpdateFence`].

use loom::sync::Arc;
use loom::thread;

use crate::policy::PushUpdateFence;

#[test]
fn loom_push_update_fence_single_winner() {
    loom::model(|| {
        let fence = Arc::new(PushUpdateFence::new(3));
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let t1 = thread::spawn(move || f1.try_begin_push(3));
        let t2 = thread::spawn(move || f2.try_begin_push(3));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        match (r1, r2) {
            (Some(4), None) | (None, Some(4)) => {}
            other => panic!("expected exactly one winner claiming seq 4, got {other:?}"),
        }
        assert_eq!(fence.current_seq(), 4);
    });
}

#[test]
fn loom_snapshot_high_water_monotonic() {
    loom::model(|| {
        let fence = Arc::new(PushUpdateFence::new(2));
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let t1 = thread::spawn(move || f1.record_snapshot(9));
        let t2 = thread::spawn(move || f2.record_snapshot(6));

        let p1 = t1.join().unwrap();
        let p2 = t2.join().unwrap();

        assert!(p1 >= 2);
        assert!(p2 >= 2);
        assert_eq!(fence.current_seq(), 9);
    });
}
