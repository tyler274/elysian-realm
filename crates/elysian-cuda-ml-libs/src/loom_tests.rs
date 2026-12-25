//! Loom DPOR concurrency tests for [`MlDispatchLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::abi::MlDispatchLedger;

#[test]
fn loom_concurrent_dispatch_and_finalize_linearizable() {
    loom::model(|| {
        let ledger = Arc::new(MlDispatchLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record_coop_mat()));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || u64::from(l2.record_fallback()));

        let frozen = ledger.finalize();
        let after_ok = ledger.record_error();

        let accepted_coop = t1.join().unwrap();
        let accepted_fb = t2.join().unwrap();

        assert!(!after_ok);
        assert!(frozen.finalized);
        assert_eq!(frozen.errors, 0);

        let final_snap = ledger.snapshot();
        assert!(final_snap.finalized);
        assert_eq!(final_snap.coop_mat_dispatches, accepted_coop);
        assert_eq!(final_snap.fallback_dispatches, accepted_fb);
        assert_eq!(final_snap.errors, 0);
        assert!(frozen.coop_mat_dispatches <= accepted_coop);
        assert!(frozen.fallback_dispatches <= accepted_fb);
    });
}

#[test]
fn loom_double_finalize_identical() {
    loom::model(|| {
        let ledger = Arc::new(MlDispatchLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.record_coop_mat());

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.finalize());

        let s_main = ledger.finalize();
        let accepted = u64::from(t1.join().unwrap());
        let s_t2 = t2.join().unwrap();

        assert_eq!(s_main, s_t2);
        assert!(s_main.finalized);
        assert_eq!(s_main.coop_mat_dispatches, accepted);
        assert_eq!(s_main.total(), accepted);
    });
}
