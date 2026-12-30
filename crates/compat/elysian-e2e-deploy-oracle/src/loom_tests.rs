//! Loom DPOR concurrency proofs for [`SnapshotRollbackLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::{LatchPhase, SnapshotRollbackLatch};

#[test]
fn loom_concurrent_fault_prevents_commit() {
    loom::model(|| {
        let latch = Arc::new(SnapshotRollbackLatch::new());
        latch.record_snapshot(99).unwrap();
        latch.mark_deployed().unwrap();

        let l1 = Arc::clone(&latch);
        let t_fault = thread::spawn(move || {
            let _ = l1.inject_fault();
        });

        let l2 = Arc::clone(&latch);
        let t_commit = thread::spawn(move || {
            let _ = l2.try_commit();
        });

        t_fault.join().unwrap();
        t_commit.join().unwrap();

        let snap = latch.snapshot();
        // Either fault beat commit (Committed is unreachable) or commit happened before fault
        // (in which case inject_fault was rejected so fault_injected stays false).
        assert!(!(snap.fault_injected && snap.phase == LatchPhase::Committed));
        assert_eq!(snap.snapshot_id, 99);
    });
}

#[test]
fn loom_seal_is_absorbing_under_concurrency() {
    loom::model(|| {
        let latch = Arc::new(SnapshotRollbackLatch::new());
        latch.record_snapshot(42).unwrap();

        let l1 = Arc::clone(&latch);
        let t_seal = thread::spawn(move || {
            let _ = l1.seal();
        });

        let l2 = Arc::clone(&latch);
        let t_deploy = thread::spawn(move || {
            let _ = l2.mark_deployed();
            let _ = l2.inject_fault();
        });

        t_seal.join().unwrap();
        t_deploy.join().unwrap();

        let after_seal = latch.snapshot();
        assert!(after_seal.sealed);
        // Once sealed, every subsequent mutation must fail closed and leave state intact.
        assert!(latch.mark_deployed().is_err());
        assert!(latch.inject_fault().is_err());
        assert!(latch.try_commit().is_err());
        assert!(latch.complete_rollback().is_err());
        assert_eq!(latch.snapshot(), after_seal);
    });
}
