//! Exhaustive Loom DPOR tests for `AtomicVgspCtlLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::{AtomicVgspCtlLatch, CTL_ACTIVE_MASK, CTL_FAULT_BIT};

#[test]
fn loom_fault_absorbs_concurrent_acquire_and_flr() {
    loom::model(|| {
        let latch = Arc::new(AtomicVgspCtlLatch::new());
        assert!(latch.arm_restore());

        let l1 = Arc::clone(&latch);
        let t_acq = thread::spawn(move || l1.try_acquire_slot());
        let l2 = Arc::clone(&latch);
        let t_fault = thread::spawn(move || l2.trip_fault());

        let _acq = t_acq.join().unwrap();
        let _flt = t_fault.join().unwrap();
        let final_word = latch.load();
        assert_ne!(final_word & CTL_FAULT_BIT, 0);
        assert!(!AtomicVgspCtlLatch::can_rebind_word(final_word));
        assert!(!latch.try_acquire_slot());
        assert!(!latch.mark_flr_done());
    });
}

#[test]
fn loom_concurrent_release_and_flr_respects_zero_active() {
    loom::model(|| {
        let latch = Arc::new(AtomicVgspCtlLatch::new());
        assert!(latch.arm_restore());
        assert!(latch.try_acquire_slot());

        let l1 = Arc::clone(&latch);
        let t_rel = thread::spawn(move || l1.release_slot());
        let l2 = Arc::clone(&latch);
        let t_flr = thread::spawn(move || l2.mark_flr_done());

        let released = t_rel.join().unwrap();
        let flr_done = t_flr.join().unwrap();
        assert!(released);
        if flr_done {
            assert_eq!(latch.load() & CTL_ACTIVE_MASK, 0);
            assert!(AtomicVgspCtlLatch::can_rebind_word(latch.load()));
        }
    });
}
