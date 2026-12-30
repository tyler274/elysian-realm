//! Loom DPOR concurrency tests for `AtomicFpgaWatchdogLatch` (`DAB-1436`).

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicFpgaWatchdogLatch;

#[test]
fn loom_watchdog_fault_prevents_commit_and_rearm() {
    loom::model(|| {
        let latch = Arc::new(AtomicFpgaWatchdogLatch::new());
        latch.open_decoupler();
        assert!(latch.try_arm_pr_trial());

        let l1 = latch.clone();
        let l2 = latch.clone();

        let t1 = thread::spawn(move || {
            l1.trigger_watchdog_fault();
        });
        let t2 = thread::spawn(move || l2.try_commit_healthy());

        t1.join().unwrap();
        let _committed = t2.join().unwrap();

        assert!(latch.is_fault_latched());
        assert!(latch.rollback_pending());
        assert!(!latch.try_arm_pr_trial());
        assert!(!latch.try_commit_healthy());
    });
}

#[test]
fn loom_pr_arm_is_mutually_exclusive() {
    loom::model(|| {
        let latch = Arc::new(AtomicFpgaWatchdogLatch::new());
        latch.open_decoupler();

        let l1 = latch.clone();
        let l2 = latch.clone();

        let t1 = thread::spawn(move || l1.try_arm_pr_trial());
        let t2 = thread::spawn(move || l2.try_arm_pr_trial());

        let a = t1.join().unwrap();
        let b = t2.join().unwrap();
        assert!(a ^ b);
    });
}
