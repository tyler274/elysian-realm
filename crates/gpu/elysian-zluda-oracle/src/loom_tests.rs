//! Loom DPOR concurrency proofs for [`crate::latch::AtomicOracleLatch`].

use crate::latch::{AtomicOracleLatch, OracleLatchState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_regression_dominates_finish_passed() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleLatch::new());
        let _ = latch.start_run().unwrap();

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_regression());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.finish_passed());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        assert_eq!(latch.snapshot().0, OracleLatchState::RegressionDetected);
    });
}
