//! Loom DPOR concurrency test for `AtomicAArch64Latch`.

use loom::sync::Arc;
use loom::thread;

use crate::error::ModelError;
use crate::latch::AtomicAArch64Latch;

#[test]
fn loom_aarch64_latch_fault_absorbs() {
    loom::model(|| {
        let latch = Arc::new(AtomicAArch64Latch::new());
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
        assert_eq!(latch.mark_ready(), Err(ModelError::Faulted));
    });
}
