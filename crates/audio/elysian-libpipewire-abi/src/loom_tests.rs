//! Loom DPOR concurrency tests for `AtomicAbiLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::core::{AtomicAbiLatch, PwAbiError};

#[test]
fn loom_abi_latch_fault_absorbs() {
    loom::model(|| {
        let latch = Arc::new(AtomicAbiLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.init();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.fault();
        });

        let _ = t1.join();
        let _ = t2.join();

        assert!(latch.is_faulted());
        assert_eq!(latch.init(), Err(PwAbiError::Faulted));
        let _ = latch.deinit();
        assert!(latch.is_faulted());
        assert_eq!(latch.init(), Err(PwAbiError::Faulted));
    });
}
