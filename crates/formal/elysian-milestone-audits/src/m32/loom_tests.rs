//! Loom DPOR concurrency tests for `AtomicM32AuditLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::m32::latch::AtomicM32AuditLatch;

#[test]
fn loom_violation_always_overrides_seal_clean() {
    loom::model(|| {
        let latch = Arc::new(AtomicM32AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.record_violation());
        let t2 = thread::spawn(move || l2.try_seal_clean());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        let (v, tripped, sealed) = latch.snapshot();
        assert_eq!(v, 1);
        assert!(tripped);
        assert!(!sealed);
    });
}

#[test]
fn loom_concurrent_violations_never_lost() {
    loom::model(|| {
        let latch = Arc::new(AtomicM32AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.record_violation());
        let t2 = thread::spawn(move || l2.record_violation());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        let (v, tripped, sealed) = latch.snapshot();
        assert_eq!(v, 2);
        assert!(tripped);
        assert!(!sealed);
    });
}
