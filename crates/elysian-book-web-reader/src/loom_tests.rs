//! Loom DPOR concurrency tests for [`crate::session::WebReaderSessionLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::session::WebReaderSessionLedger;

#[test]
fn loom_session_telemetry_exact() {
    loom::model(|| {
        let ledger = Arc::new(WebReaderSessionLedger::new());
        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || {
            l1.record_seek();
            l1.set_active_chapter(1);
        });
        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || {
            l2.record_tooltip_open();
            l2.set_active_chapter(2);
        });

        t1.join().unwrap();
        t2.join().unwrap();
        let (seeks, opens, ch) = ledger.snapshot();
        assert_eq!(seeks, 1);
        assert_eq!(opens, 1);
        assert!(ch == 1 || ch == 2);
    });
}

#[test]
fn loom_concurrent_reader_observer() {
    loom::model(|| {
        let ledger = Arc::new(WebReaderSessionLedger::new());
        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || {
            l1.record_seek();
            l1.set_active_chapter(3);
        });
        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || {
            let (seeks, opens, ch) = l2.snapshot();
            assert!(seeks <= 1);
            assert_eq!(opens, 0);
            assert!(ch == 0 || ch == 3);
        });
        t1.join().unwrap();
        t2.join().unwrap();
    });
}
