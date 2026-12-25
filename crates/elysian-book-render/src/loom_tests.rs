//! Loom DPOR concurrency tests for [`crate::worker::RenderBatchLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::worker::RenderBatchLedger;

#[test]
fn loom_render_track_ids_unique() {
    loom::model(|| {
        let ledger = Arc::new(RenderBatchLedger::new());
        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.next_track_id());
        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.next_track_id());

        let id1 = t1.join().unwrap();
        let id2 = t2.join().unwrap();
        assert_ne!(id1, id2);
        assert!((id1 == 1 && id2 == 2) || (id1 == 2 && id2 == 1));
    });
}

#[test]
fn loom_render_outcome_totals_exact() {
    loom::model(|| {
        let ledger = Arc::new(RenderBatchLedger::new());
        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.record(true, 1));
        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.record(false, 2));

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(ledger.totals(), (1, 3, 1));
    });
}
