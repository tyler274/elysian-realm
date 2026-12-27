//! Loom DPOR concurrency verification for [`crate::latch::AtomicDx12Latch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicDx12Latch;

#[test]
fn loom_dx12_latch_fault_absorbs_concurrent_compiles() {
    loom::model(|| {
        let latch = Arc::new(AtomicDx12Latch::new(1, 0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.record_pipeline_compiled();
        });
        let t2 = thread::spawn(move || {
            let (_, _, faulted) = l2.latch_fault();
            assert!(faulted);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, compiled, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(compiled, 1);
        assert!(faulted);
    });
}

#[test]
fn loom_dx12_latch_epoch_advance_preserves_fault() {
    loom::model(|| {
        let latch = Arc::new(AtomicDx12Latch::new(0, 2));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.advance_epoch();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.latch_fault();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (epoch, compiled, faulted) = latch.snapshot();
        assert_eq!(epoch, 1);
        assert_eq!(compiled, 2);
        assert!(faulted);
    });
}
