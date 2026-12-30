//! Loom DPOR test for `AtomicMetalLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicMetalLatch;

#[test]
fn loom_metal_fault_absorbs_concurrent_compile() {
    loom::model(|| {
        let latch = Arc::new(AtomicMetalLatch::new(1, 0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.record_shader_compiled();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.latch_fault();
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let (epoch, compiled, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(compiled, 1);
        assert!(faulted);
    });
}
