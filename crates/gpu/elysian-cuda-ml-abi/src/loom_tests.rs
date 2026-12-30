//! Loom DPOR concurrency tests for [`AbiCallLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::boundary::{AbiCallLedger, ElysianAbiStatus};

#[test]
fn loom_abi_ledger_concurrent_status_and_finalize() {
    loom::model(|| {
        let ledger = Arc::new(AbiCallLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record_status(ElysianAbiStatus::Ok)));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || u64::from(l2.record_status(ElysianAbiStatus::NullPointer)));

        let frozen = ledger.finalize();
        let after_ok = ledger.record_status(ElysianAbiStatus::PanicCaught);

        let ok_cnt = t1.join().unwrap();
        let err_cnt = t2.join().unwrap();

        assert!(!after_ok);
        assert_eq!(frozen.finalized, 1);
        assert_eq!(frozen.caught_panics, 0);

        let post = ledger.snapshot();
        assert_eq!(post.finalized, 1);
        assert_eq!(post.ok_calls, ok_cnt);
        assert_eq!(post.err_calls, err_cnt);
        assert_eq!(post.caught_panics, 0);
        assert!(frozen.ok_calls <= ok_cnt);
        assert!(frozen.err_calls <= err_cnt);
    });
}

#[test]
fn loom_abi_ledger_double_finalize_identical() {
    loom::model(|| {
        let ledger = Arc::new(AbiCallLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record_status(ElysianAbiStatus::Ok)));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.finalize());

        let s_main = ledger.finalize();
        let ok_cnt = t1.join().unwrap();
        let s_t2 = t2.join().unwrap();

        assert_eq!(s_main, s_t2);
        assert_eq!(s_main.finalized, 1);
        assert_eq!(s_main.ok_calls, ok_cnt);
        assert_eq!(s_main.total(), ok_cnt);
    });
}
