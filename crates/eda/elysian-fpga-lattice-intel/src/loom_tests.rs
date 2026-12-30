//! Loom DPOR concurrency tests for `AtomicBackendVerifyLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicBackendVerifyLatch;

#[test]
fn loom_verify_latch_fault_absorbing_with_concurrent_commits() {
    loom::model(|| {
        let latch = Arc::new(AtomicBackendVerifyLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.record_verified();
            l1.latch_fault();
        });
        let t2 = thread::spawn(move || {
            l2.record_verified();
            l2.record_verified();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, count) = latch.snapshot();
        assert!(faulted, "fault bit must stay permanently latched");
        assert_eq!(count, 3, "all concurrent verified increments must commit");
    });
}
