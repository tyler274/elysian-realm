//! Loom DPOR concurrency proofs for `AtomicM31AuditLatch`.

use alloc::sync::Arc;
use loom::thread;

use crate::latch::AtomicM31AuditLatch;

#[test]
fn loom_violation_always_clears_sealed_clean() {
    loom::model(|| {
        let latch = Arc::new(AtomicM31AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.try_seal_clean();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.record_violation();
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let (violations, tripped, sealed) = latch.snapshot();
        assert_eq!(violations, 1);
        assert!(tripped);
        assert!(!sealed);
    });
}

#[test]
fn loom_seal_after_violation_rejected() {
    loom::model(|| {
        let latch = Arc::new(AtomicM31AuditLatch::new());
        let _ = latch.record_violation();
        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_seal_clean());
        assert!(!t1.join().unwrap());
        assert_eq!(latch.snapshot(), (1, true, false));
    });
}
