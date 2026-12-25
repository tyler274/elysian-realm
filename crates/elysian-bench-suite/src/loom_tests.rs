//! Loom DPOR concurrency tests for [`AtomicBenchLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::ledger::AtomicBenchLedger;

#[test]
fn loom_concurrent_record_and_seal_linearizable() {
    loom::model(|| {
        let ledger = Arc::new(AtomicBenchLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record_pass()));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || u64::from(l2.record_fail()));

        let frozen = ledger.seal();
        let after_ok = ledger.record_pass();

        let accepted_pass = t1.join().unwrap();
        let accepted_fail = t2.join().unwrap();

        assert!(!after_ok);
        assert!(frozen.sealed);

        let final_snap = ledger.snapshot();
        assert!(final_snap.sealed);
        assert_eq!(final_snap.passed, accepted_pass);
        assert_eq!(final_snap.failed, accepted_fail);
        assert!(frozen.passed <= accepted_pass);
        assert!(frozen.failed <= accepted_fail);
    });
}

#[test]
fn loom_double_seal_is_idempotent() {
    loom::model(|| {
        let ledger = Arc::new(AtomicBenchLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record_pass()));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.seal());

        let s_main = ledger.seal();
        let accepted = t1.join().unwrap();
        let s_t2 = t2.join().unwrap();

        assert_eq!(s_main, s_t2);
        assert!(s_main.sealed);
        assert_eq!(s_main.passed, accepted);
        assert_eq!(s_main.failed, 0);
        assert_eq!(s_main.total(), accepted);
    });
}
