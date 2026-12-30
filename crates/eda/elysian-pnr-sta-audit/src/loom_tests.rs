//! Loom DPOR concurrency proofs for [`crate::audit_ledger::AtomicPnrAuditLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::audit_ledger::AtomicPnrAuditLedger;

#[test]
fn loom_pnr_ledger_no_lost_updates_and_causal_visibility() {
    loom::model(|| {
        let ledger = Arc::new(AtomicPnrAuditLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.record(true));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.record(false));

        let snap = ledger.snapshot();
        if snap.total == 2 {
            assert_eq!(snap.allowed, 1);
            assert_eq!(snap.denied, 1);
        } else {
            assert!(snap.total <= 2);
        }

        t1.join().expect("auditor 1");
        t2.join().expect("auditor 2");

        let final_snap = ledger.snapshot();
        assert_eq!(final_snap.total, 2);
        assert_eq!(final_snap.allowed, 1);
        assert_eq!(final_snap.denied, 1);
    });
}
