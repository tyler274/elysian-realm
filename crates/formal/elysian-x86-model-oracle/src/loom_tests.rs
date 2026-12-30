//! Loom DPOR concurrency tests for [`crate::latch::AtomicX86OracleLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicX86OracleLatch;

#[test]
fn loom_fault_bit_is_strictly_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicX86OracleLatch::new(1, 0));

        let l1 = Arc::clone(&latch);
        let t_step = thread::spawn(move || {
            let _ = l1.record_step();
            let _ = l1.advance_epoch();
        });

        let l2 = Arc::clone(&latch);
        let t_fault = thread::spawn(move || {
            let (_e, _c, faulted) = l2.trip_fault();
            assert!(faulted);
            // Calling record_step and advance_epoch after tripping fault must preserve fault.
            let snap_before = l2.snapshot();
            assert!(snap_before.2);
            let snap_after_step = l2.record_step();
            assert_eq!(snap_after_step, snap_before);
            let snap_after_epoch = l2.advance_epoch();
            assert_eq!(snap_after_epoch, snap_before);
        });

        t_step.join().unwrap();
        t_fault.join().unwrap();

        let (epoch, _count, faulted) = latch.snapshot();
        assert!(faulted);
        assert!(latch.is_faulted());
        assert!(epoch >= 1);
    });
}
