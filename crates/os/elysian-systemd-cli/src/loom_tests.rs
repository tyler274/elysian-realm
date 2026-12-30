//! Loom DPOR tests for `AtomicCliState`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicCliState;

#[test]
fn loom_cli_latch_fault_absorbs_and_blocks_enter() {
    loom::model(|| {
        let latch = Arc::new(AtomicCliState::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            if l1.try_enter() {
                l1.leave();
            }
        });
        let t2 = thread::spawn(move || {
            l2.latch_fault();
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let (faulted, _epoch, active) = latch.snapshot();
        assert!(faulted);
        assert_eq!(active, 0);
        assert!(!latch.try_enter());
    });
}
