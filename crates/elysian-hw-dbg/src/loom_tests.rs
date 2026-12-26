//! Loom DPOR concurrency proofs for [`crate::latch::AtomicDebugRunLatch`].

use crate::latch::{AtomicDebugRunLatch, DebugRunState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_step_and_resume_mutually_exclusive() {
    loom::model(|| {
        let latch = Arc::new(AtomicDebugRunLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_begin_step());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.try_resume());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert!(r1.is_ok() ^ r2.is_ok());
        latch.halt().unwrap();
        assert_eq!(latch.snapshot().0, DebugRunState::Halted);
    });
}

#[test]
fn loom_fault_absorbs_resume() {
    loom::model(|| {
        let latch = Arc::new(AtomicDebugRunLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_fault());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.try_resume());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        assert_eq!(latch.snapshot().0, DebugRunState::Faulted);
        assert!(latch.halt().is_err());
        assert!(latch.recover_halted().is_ok());
    });
}
