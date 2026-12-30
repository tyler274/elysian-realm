//! Loom DPOR concurrency verification for [`AtomicOracleLatch`].

use std::sync::Arc;

use loom::thread;

use crate::latch::AtomicOracleLatch;

#[test]
fn loom_oracle_latch_concurrent_verify_and_mismatch() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleLatch::new(0, 0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.record_verified();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.record_mismatch();
        });
        t1.join().expect("t1");
        t2.join().expect("t2");
        let (verified, mismatches, faulted) = latch.snapshot();
        assert_eq!(verified, 1);
        assert_eq!(mismatches, 1);
        assert!(faulted);
        assert!(latch.is_faulted());
    });
}
