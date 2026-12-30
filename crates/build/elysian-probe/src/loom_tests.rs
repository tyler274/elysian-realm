//! Loom DPOR concurrency proofs for [`crate::latch::AtomicProbeSessionLatch`].

use crate::latch::{AtomicProbeSessionLatch, ProbeLatchState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_exclusive_probe_acquire() {
    loom::model(|| {
        let latch = Arc::new(AtomicProbeSessionLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.acquire(1));

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.acquire(2));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert!(r1.is_ok() ^ r2.is_ok());
        if let Ok(e) = r1 {
            assert_eq!(latch.snapshot(), (ProbeLatchState::Owned, 1, e));
            latch.release(1, e).unwrap();
        } else if let Ok(e) = r2 {
            assert_eq!(latch.snapshot(), (ProbeLatchState::Owned, 2, e));
            latch.release(2, e).unwrap();
        }
    });
}

#[test]
fn loom_fault_absorbs_acquire() {
    loom::model(|| {
        let latch = Arc::new(AtomicProbeSessionLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_fault());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.acquire(5));

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        assert_eq!(latch.snapshot().0, ProbeLatchState::Faulted);
        assert!(latch.recover().is_ok());
        assert_eq!(latch.snapshot().0, ProbeLatchState::Idle);
    });
}
