//! Loom DPOR concurrency tests for `AtomicOracleLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicOracleLatch;

#[test]
fn loom_oracle_latch_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.record_run();
            l1.latch_fault();
        });
        let t2 = thread::spawn(move || {
            l2.record_run();
            l2.record_run();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, runs) = latch.snapshot();
        assert!(faulted);
        assert_eq!(runs, 3);
    });
}
