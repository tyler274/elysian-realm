//! Loom DPOR concurrency tests for [`crate::ledger::DirectorAuditLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::ledger::DirectorAuditLedger;

#[test]
fn loom_ledger_cue_ids_unique() {
    loom::model(|| {
        let ledger = Arc::new(DirectorAuditLedger::new());
        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.next_cue_id());
        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.next_cue_id());

        let id1 = t1.join().unwrap();
        let id2 = t2.join().unwrap();
        assert_ne!(id1, id2);
        assert!((id1 == 1 && id2 == 2) || (id1 == 2 && id2 == 1));
    });
}

#[test]
fn loom_ledger_records_exact_approve_reject_totals() {
    loom::model(|| {
        let ledger = Arc::new(DirectorAuditLedger::new());
        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.record_decision(true));
        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.record_decision(false));

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(ledger.totals(), (1, 1));
    });
}
