//! Loom DPOR concurrency tests for [`OrtRunLedger`].

use elysian_cuda_ecosystem::SuiteStatus;
use loom::sync::Arc;
use loom::thread;

use crate::ledger::OrtRunLedger;

#[test]
fn loom_ort_ledger_concurrent_record_and_finalize() {
    loom::model(|| {
        let ledger = Arc::new(OrtRunLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record(SuiteStatus::Pass)));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || u64::from(l2.record(SuiteStatus::Xfail)));

        let frozen = ledger.finalize();
        let after_ok = ledger.record(SuiteStatus::Fail);

        let p = t1.join().unwrap();
        let x = t2.join().unwrap();

        assert!(!after_ok);
        assert!(frozen.finalized);
        assert_eq!(frozen.fail, 0);

        let post = ledger.snapshot();
        assert!(post.finalized);
        assert_eq!(post.pass, p);
        assert_eq!(post.xfail, x);
        assert_eq!(post.fail, 0);
        assert!(frozen.pass <= p);
        assert!(frozen.xfail <= x);
    });
}

#[test]
fn loom_ort_ledger_double_finalize_identical() {
    loom::model(|| {
        let ledger = Arc::new(OrtRunLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record(SuiteStatus::Pass)));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.finalize());

        let s_main = ledger.finalize();
        let p = t1.join().unwrap();
        let s_t2 = t2.join().unwrap();

        assert_eq!(s_main, s_t2);
        assert!(s_main.finalized);
        assert_eq!(s_main.pass, p);
        assert_eq!(s_main.total(), p);
    });
}
