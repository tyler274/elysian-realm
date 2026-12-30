//! Loom DPOR concurrency proofs for `AtomicRunLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::stats::AtomicRunLatch;

#[test]
fn loom_run_latch_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicRunLatch::new());
        let a = Arc::clone(&latch);
        let b = Arc::clone(&latch);
        let h1 = thread::spawn(move || {
            a.record_ok();
            a.record_fault();
        });
        let h2 = thread::spawn(move || {
            b.record_ok();
        });
        h1.join().expect("h1");
        h2.join().expect("h2");
        let snap = latch.snapshot();
        assert_eq!(snap.completed, 2);
        assert!(snap.faulted);
    });
}
