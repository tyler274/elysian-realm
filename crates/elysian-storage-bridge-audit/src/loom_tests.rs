//! Loom DPOR concurrency proofs for [`crate::rdma_audit::AtomicAuditLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::rdma_audit::AtomicAuditLedger;

#[test]
fn loom_ledger_no_lost_updates_and_causal_visibility() {
    loom::model(|| {
        let ledger = Arc::new(AtomicAuditLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.record(true));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.record(false));

        let snap = ledger.snapshot();
        if snap.checks_total == 2 {
            assert_eq!(snap.allowed_total, 1);
            assert_eq!(snap.denied_total, 1);
        } else {
            assert!(snap.checks_total <= 2);
        }

        t1.join().expect("auditor 1");
        t2.join().expect("auditor 2");

        let final_snap = ledger.snapshot();
        assert_eq!(final_snap.checks_total, 2);
        assert_eq!(final_snap.allowed_total, 1);
        assert_eq!(final_snap.denied_total, 1);
    });
}
