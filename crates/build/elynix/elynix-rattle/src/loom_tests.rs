//! Loom DPOR concurrency proofs for [`AtomicRattleLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::latch::{AtomicRattleLatch, unpack_rattle_latch};

#[test]
fn loom_rattle_latch_monotonic_and_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicRattleLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.advance_epoch();
            l1.trip_fault();
            l1.advance_epoch().is_err()
        });
        let t2 = thread::spawn(move || {
            let _ = l2.set_active(true);
            let _ = l2.advance_epoch();
        });

        let rejected_after_fault = t1.join().expect("t1");
        t2.join().expect("t2");
        assert!(rejected_after_fault);
        assert!(latch.is_faulted());
        let (_, epoch, faulted) = unpack_rattle_latch(latch.load());
        assert!(faulted);
        assert!(epoch <= 2);
        assert!(latch.advance_epoch().is_err());
        assert!(latch.set_active(false).is_err());
    });
}
