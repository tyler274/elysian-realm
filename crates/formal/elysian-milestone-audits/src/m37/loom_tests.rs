//! Loom DPOR concurrency tests for `AtomicM37AuditLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::m37::latch::AtomicM37AuditLatch;

#[test]
fn loom_m37_fault_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicM37AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            l1.latch_fault();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.record_finding();
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let (faulted, epoch) = latch.snapshot();
        assert!(faulted);
        assert!(epoch >= 2);
    });
}

#[test]
fn loom_m37_concurrent_findings_monotonic() {
    loom::model(|| {
        let latch = Arc::new(AtomicM37AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.record_finding());
        let t2 = thread::spawn(move || l2.record_finding());
        let e1 = t1.join().unwrap();
        let e2 = t2.join().unwrap();
        assert!(e1 >= 1 && e2 >= 1);
        assert_ne!(e1, e2);
        let (faulted, final_epoch) = latch.snapshot();
        assert!(!faulted);
        assert_eq!(final_epoch, 2);
    });
}
