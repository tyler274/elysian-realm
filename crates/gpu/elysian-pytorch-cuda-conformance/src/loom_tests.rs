//! Loom DPOR concurrency tests for [`AtomicSuiteLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::streams::AtomicSuiteLatch;

#[test]
fn loom_concurrent_record_and_finalize_linearizable() {
    loom::model(|| {
        let latch = Arc::new(AtomicSuiteLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || u64::from(l1.record_pass()));

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || u64::from(l2.record_fail()));

        let frozen = latch.finalize();
        let after_ok = latch.record_pass();

        let accepted_pass = t1.join().unwrap();
        let accepted_fail = t2.join().unwrap();

        assert!(!after_ok);
        assert!(frozen.finalized);

        let final_snap = latch.snapshot();
        assert!(final_snap.finalized);
        assert_eq!(final_snap.passed, accepted_pass);
        assert_eq!(final_snap.failed, accepted_fail);
        assert!(frozen.passed <= accepted_pass);
        assert!(frozen.failed <= accepted_fail);
    });
}

#[test]
fn loom_double_finalize_is_idempotent() {
    loom::model(|| {
        let latch = Arc::new(AtomicSuiteLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || u64::from(l1.record_pass()));

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.finalize());

        let s_main = latch.finalize();
        let accepted = t1.join().unwrap();
        let s_t2 = t2.join().unwrap();

        assert_eq!(s_main, s_t2);
        assert!(s_main.finalized);
        assert_eq!(s_main.passed, accepted);
        assert_eq!(s_main.failed, 0);
        assert_eq!(s_main.total(), accepted);
    });
}
