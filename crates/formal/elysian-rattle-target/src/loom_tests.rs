//! Loom DPOR concurrency tests for [`AtomicRattleTargetLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicRattleTargetLatch;

#[test]
fn loom_latch_concurrent_verdicts_and_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicRattleTargetLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.record_verdict();
        });
        let t2 = thread::spawn(move || {
            l2.fault();
            assert!(l2.is_faulted());
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, epoch, verified) = latch.snapshot();
        assert!(faulted);
        assert_eq!(epoch, 0);
        assert!(verified <= 1);
        assert!(latch.record_verdict().is_err());
    });
}

#[test]
fn loom_latch_begin_epoch_interleaving() {
    loom::model(|| {
        let latch = Arc::new(AtomicRattleTargetLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.begin_epoch().unwrap());
        let t2 = thread::spawn(move || l2.begin_epoch().unwrap());

        let e1 = t1.join().unwrap();
        let e2 = t2.join().unwrap();
        assert_ne!(e1, e2);

        let (faulted, epoch, verified) = latch.snapshot();
        assert!(!faulted);
        assert_eq!(epoch, 2);
        assert_eq!(verified, 0);
    });
}
