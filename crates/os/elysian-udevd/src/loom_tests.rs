//! Loom DPOR concurrency tests for `AtomicUdevLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::monitor::AtomicUdevLatch;

#[test]
fn loom_udev_latch_fault_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicUdevLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.start();
            let _ = l1.advance_seq();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.fault();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (_, running, faulted) = latch.snapshot();
        assert!(faulted);
        assert!(!running);
        assert!(latch.start().is_err());
        assert!(latch.advance_seq().is_err());
    });
}
