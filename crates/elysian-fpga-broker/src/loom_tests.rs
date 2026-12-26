//! Loom DPOR concurrency proofs for [`crate::latch::AtomicBrokerSlotLatch`].

use crate::latch::{AtomicBrokerSlotLatch, BrokerLatchState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_lease_and_swap_are_mutually_exclusive() {
    loom::model(|| {
        let latch = Arc::new(AtomicBrokerSlotLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_lease());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.try_begin_swap());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert!(!(r1.is_ok() && r2.is_ok()));
        match (r1, r2) {
            (Ok(e), Err(_)) => {
                assert_eq!(latch.snapshot(), (BrokerLatchState::Leased, e));
                latch.release(e).unwrap();
            }
            (Err(_), Ok(e)) => {
                assert_eq!(latch.snapshot(), (BrokerLatchState::Swapping, e));
                latch.release(e).unwrap();
            }
            _ => panic!("exactly one transition must succeed from Free"),
        }
    });
}

#[test]
fn loom_fault_absorbs_concurrent_lease() {
    loom::model(|| {
        let latch = Arc::new(AtomicBrokerSlotLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_fault());

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.try_lease());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        let (state, _) = latch.snapshot();
        assert_eq!(state, BrokerLatchState::Faulted);
        assert!(latch.rollback().is_ok());
        assert_eq!(latch.snapshot().0, BrokerLatchState::Free);
    });
}
