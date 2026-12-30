//! Loom DPOR tests for `AtomicNssPamState`.

use loom::sync::Arc;
use loom::thread;

use crate::core::AtomicNssPamState;

#[test]
fn loom_nss_pam_fault_absorbs_and_blocks_open() {
    loom::model(|| {
        let latch = Arc::new(AtomicNssPamState::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            if l1.try_open() {
                l1.close_one();
            }
        });
        let t2 = thread::spawn(move || {
            l2.latch_fault();
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let (faulted, sessions) = latch.snapshot();
        assert!(faulted);
        assert_eq!(sessions, 0);
        assert!(!latch.try_open());
    });
}
