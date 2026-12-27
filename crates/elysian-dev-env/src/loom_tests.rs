//! Loom DPOR concurrency proofs for [`crate::latch::AtomicDevEnvLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicDevEnvLatch;

#[test]
fn loom_fault_latch_absorbs_concurrent_advance() {
    loom::model(|| {
        let latch = Arc::new(AtomicDevEnvLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.try_advance());
        let t2 = thread::spawn(move || l2.latch_fault());

        let adv = t1.join().expect("advance thread");
        let fault = t2.join().expect("fault thread");

        assert!(fault.faulted);
        let final_snap = latch.load();
        assert!(final_snap.faulted);
        assert!(final_snap.epoch <= 1);
        if let Some(s) = adv {
            assert!(!s.faulted);
            assert_eq!(s.epoch, 1);
            assert_eq!(final_snap.epoch, 1);
        }
        assert_eq!(latch.try_advance(), None);
    });
}

#[test]
fn loom_concurrent_advances_are_strictly_monotonic() {
    loom::model(|| {
        let latch = Arc::new(AtomicDevEnvLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.try_advance());
        let t2 = thread::spawn(move || l2.try_advance());

        let s1 = t1.join().expect("t1").expect("healthy advance");
        let s2 = t2.join().expect("t2").expect("healthy advance");

        assert_ne!(s1.epoch, s2.epoch);
        assert_eq!(latch.load().epoch, 2);
        assert!(!latch.load().faulted);
    });
}
