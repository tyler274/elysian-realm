//! Loom DPOR concurrency tests for [`crate::latch::AtomicAuditLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicAuditLatch;

#[test]
fn loom_audit_latch_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicAuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.record_probe_pass();
        });
        let t2 = thread::spawn(move || {
            l2.trip_fault();
            assert!(!l2.record_probe_pass());
        });

        t1.join().expect("t1 join");
        t2.join().expect("t2 join");

        let (faulted, _epoch, count) = latch.snapshot();
        assert!(faulted);
        assert!(count <= 1);
    });
}
