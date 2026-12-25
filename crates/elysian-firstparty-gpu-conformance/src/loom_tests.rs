//! Loom DPOR concurrency tests for `elysian-firstparty-gpu-conformance`.

use loom::sync::Arc;
use loom::thread;

use crate::ConformanceError;
use crate::ledger::AtomicRunLedger;
use crate::policy::WorkloadStatus;

#[test]
fn loom_ledger_concurrent_pass_fail_exact_counts() {
    loom::model(|| {
        let ledger = Arc::new(AtomicRunLedger::new());
        let t1 = {
            let l = Arc::clone(&ledger);
            thread::spawn(move || {
                l.record(WorkloadStatus::Pass).unwrap();
            })
        };
        let t2 = {
            let l = Arc::clone(&ledger);
            thread::spawn(move || {
                l.record(WorkloadStatus::Fail(ConformanceError::LicenseBlocked))
                    .unwrap();
            })
        };
        t1.join().unwrap();
        t2.join().unwrap();
        let snap = ledger.snapshot();
        assert_eq!(snap.passed, 1);
        assert_eq!(snap.failed, 1);
        assert!(!snap.sealed);
    });
}

#[test]
fn loom_ledger_seal_absorbing_blocks_late_writes() {
    loom::model(|| {
        let ledger = Arc::new(AtomicRunLedger::new());
        let writer = {
            let l = Arc::clone(&ledger);
            thread::spawn(move || l.record(WorkloadStatus::Pass))
        };
        let sealed = ledger.seal();
        let w_res = writer.join().unwrap();
        let end = ledger.snapshot();
        assert!(sealed.sealed);
        assert!(end.sealed);
        assert_eq!(end.passed, usize::from(w_res.is_ok()) as u32);
        assert_eq!(
            ledger.record(WorkloadStatus::Pass),
            Err(ConformanceError::LedgerSealed)
        );
    });
}
