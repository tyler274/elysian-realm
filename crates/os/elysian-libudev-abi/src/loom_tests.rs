//! Loom DPOR concurrency tests for `elysian-libudev-abi`.

use loom::sync::Arc;
use loom::thread;

use crate::core::AtomicAbiLatch;

#[test]
fn loom_abi_latch_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicAbiLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.init();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.fault();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, init, _epoch) = latch.snapshot();
        assert!(faulted);
        assert!(!init);
        assert!(latch.init().is_err());
    });
}
