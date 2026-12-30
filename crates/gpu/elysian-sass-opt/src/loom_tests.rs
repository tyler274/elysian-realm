//! Loom DPOR concurrency tests for `AtomicSassOptLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicSassOptLatch;

#[test]
fn loom_opt_latch_fault_absorbing_with_concurrent_commits() {
    loom::model(|| {
        let latch = Arc::new(AtomicSassOptLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.record_pass();
            l1.latch_fault();
        });
        let t2 = thread::spawn(move || {
            l2.record_pass();
            l2.record_pass();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, count) = latch.snapshot();
        assert!(faulted, "fault bit must remain permanently latched");
        assert_eq!(count, 3, "all concurrent pass commits must be preserved");
    });
}
