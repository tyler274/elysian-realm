//! Exhaustive Loom DPOR concurrency tests for [`AtomicAuditLatch`].

use crate::AuditError;
use crate::audit_latch::AtomicAuditLatch;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_violation_vs_seal_clean_mutually_exclusive() {
    loom::model(|| {
        let latch = Arc::new(AtomicAuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let lo = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.record_violation());
        let t2 = thread::spawn(move || l2.seal_clean());
        let to = thread::spawn(move || lo.snapshot());

        let r_viol = t1.join().unwrap();
        let r_seal = t2.join().unwrap();
        let obs = to.join().unwrap();

        // Never both sealed clean and tripped/violated.
        assert!(!(obs.sealed_clean && obs.tripped));
        if obs.tripped {
            assert!(obs.violations >= 1);
        }
        let fin = latch.snapshot();
        assert!(!(fin.sealed_clean && fin.tripped));
        match (r_viol, r_seal) {
            (Ok(1), Err(AuditError::AuditTripped)) => {
                assert!(fin.tripped && !fin.sealed_clean && fin.violations == 1);
            }
            (Err(AuditError::AlreadySealedClean), Ok(())) => {
                assert!(fin.sealed_clean && !fin.tripped && fin.violations == 0);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    });
}

#[test]
fn loom_concurrent_violations_count_monotonically() {
    loom::model(|| {
        let latch = Arc::new(AtomicAuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.record_violation().unwrap());
        let t2 = thread::spawn(move || l2.record_violation().unwrap());

        let c1 = t1.join().unwrap();
        let c2 = t2.join().unwrap();

        assert!((c1 == 1 && c2 == 2) || (c1 == 2 && c2 == 1));
        let fin = latch.snapshot();
        assert!(fin.tripped && !fin.sealed_clean && fin.violations == 2);
    });
}

#[test]
fn loom_double_seal_clean_is_idempotent() {
    loom::model(|| {
        let latch = Arc::new(AtomicAuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.seal_clean());
        let t2 = thread::spawn(move || l2.seal_clean());

        assert_eq!(t1.join().unwrap(), Ok(()));
        assert_eq!(t2.join().unwrap(), Ok(()));
        let fin = latch.snapshot();
        assert!(fin.sealed_clean && !fin.tripped && fin.violations == 0);
    });
}
