//! Loom DPOR concurrency tests for `AtomicSysLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::error::ElysiaError;
use crate::latch::AtomicSysLatch;

#[test]
fn loom_sys_latch_fault_absorbs() {
    loom::model(|| {
        let latch = Arc::new(AtomicSysLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.mark_ready();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.fault();
        });
        let _ = t1.join();
        let _ = t2.join();
        assert!(latch.is_faulted());
        assert!(!latch.is_ready());
        assert_eq!(latch.mark_ready(), Err(ElysiaError::eio()));
    });
}
