//! Loom DPOR concurrency tests for [`crate::fsm::AtomicSandboxLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::fsm::{AtomicSandboxLatch, SandboxPhase};

#[test]
fn loom_concurrent_create_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicSandboxLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.try_begin_create().is_ok());
        let t2 = thread::spawn(move || l2.try_begin_create().is_ok());

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();
        assert_eq!((w1 as u8) + (w2 as u8), 1);
        assert_eq!(latch.load(), (SandboxPhase::Creating, 1));
    });
}

#[test]
fn loom_stop_vs_finish_create_cannot_dodge_teardown() {
    loom::model(|| {
        let latch = Arc::new(AtomicSandboxLatch::new());
        latch.try_begin_create().unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.finish_create());
        let t2 = thread::spawn(move || l2.try_begin_stop());

        let _ = t1.join().unwrap();
        let stopped = t2.join().unwrap();
        assert!(stopped.is_ok());
        let (final_phase, _) = latch.finish_remove().unwrap();
        assert_eq!(final_phase, SandboxPhase::Removed);
    });
}

#[test]
fn loom_removed_is_permanently_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicSandboxLatch::new());
        latch.try_begin_create().unwrap();
        latch.try_begin_stop().unwrap();
        latch.finish_remove().unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_begin_create().is_err());
        let t2 = thread::spawn(move || l2.try_begin_stop().is_err());

        assert!(t1.join().unwrap());
        assert!(t2.join().unwrap());
        assert_eq!(latch.load().0, SandboxPhase::Removed);
    });
}
