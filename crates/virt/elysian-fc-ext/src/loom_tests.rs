//! Loom DPOR concurrency proofs for [`AtomicFcExtLifecycle`].

use loom::sync::Arc;
use loom::thread;

use crate::config::{AtomicFcExtLifecycle, FcExtLifecycleState};

#[test]
fn loom_validate_succeeds_exactly_once() {
    loom::model(|| {
        let lc = Arc::new(AtomicFcExtLifecycle::new());
        let l1 = Arc::clone(&lc);
        let l2 = Arc::clone(&lc);
        let t1 = thread::spawn(move || l1.mark_validated().is_ok());
        let t2 = thread::spawn(move || l2.mark_validated().is_ok());
        let r1 = t1.join().expect("t1");
        let r2 = t2.join().expect("t2");
        assert_eq!((r1 as u8) + (r2 as u8), 1);
        assert_eq!(lc.state(), FcExtLifecycleState::Validated);
    });
}

#[test]
fn loom_abort_prevents_concurrent_launch() {
    loom::model(|| {
        let lc = Arc::new(AtomicFcExtLifecycle::new());
        lc.mark_validated().expect("validate");
        let l1 = Arc::clone(&lc);
        let l2 = Arc::clone(&lc);
        let t1 = thread::spawn(move || l1.abort());
        let t2 = thread::spawn(move || l2.mark_launched().is_ok());
        t1.join().expect("t1");
        let _ = t2.join().expect("t2");
        assert_eq!(lc.state(), FcExtLifecycleState::Aborted);
        assert!(lc.mark_launched().is_err());
        assert!(lc.mark_validated().is_err());
    });
}
