//! Loom DPOR concurrency verification for [`crate::latch::AtomicDslLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicDslLatch;

#[test]
fn loom_dsl_latch_fault_absorbs_compile() {
    loom::model(|| {
        let latch = Arc::new(AtomicDslLatch::new(1, 0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.record_compiled();
        });
        let t2 = thread::spawn(move || {
            let (_, _, faulted) = l2.latch_fault();
            assert!(faulted);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, count, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(count, 1);
        assert!(faulted);
    });
}
