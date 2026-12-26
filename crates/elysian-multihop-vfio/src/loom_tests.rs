//! Exhaustive Loom DPOR concurrency tests for `AtomicMultihopLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::{AtomicMultihopLatch, LATCH_FAULTED, LATCH_RESTORED, LATCH_REVOKE_ALL_MASK};

#[test]
fn loom_fault_absorbs_concurrent_l1_l2_bind() {
    loom::model(|| {
        let latch = Arc::new(AtomicMultihopLatch::new());
        assert!(latch.try_bind_l0_l1());

        let l1 = Arc::clone(&latch);
        let t_bind = thread::spawn(move || l1.try_bind_l1_l2());
        let l2 = Arc::clone(&latch);
        let t_fault = thread::spawn(move || l2.trip_fault());

        let _bound = t_bind.join().unwrap();
        let _fault_ret = t_fault.join().unwrap();
        let final_word = latch.load();
        assert_ne!(final_word & LATCH_FAULTED, 0);
        assert!(!latch.try_bind_l1_l2());
        assert!(!latch.try_mark_restored());
    });
}

#[test]
fn loom_restore_requires_all_revocation_bits_and_no_fault() {
    loom::model(|| {
        let latch = Arc::new(AtomicMultihopLatch::new());
        assert!(latch.try_bind_l0_l1());
        assert!(latch.try_bind_l1_l2());
        latch.record_l2_quiesced();
        assert!(latch.record_l2_iotlb_invalidated());
        assert!(latch.record_l1_quiesced());

        let l1 = Arc::clone(&latch);
        let t_inv = thread::spawn(move || l1.record_l1_iotlb_invalidated());
        let l2 = Arc::clone(&latch);
        let t_restore = thread::spawn(move || l2.try_mark_restored());

        let _inv_ok = t_inv.join().unwrap();
        let restored = t_restore.join().unwrap();
        let final_word = latch.load();
        if restored {
            assert_eq!(final_word & LATCH_REVOKE_ALL_MASK, LATCH_REVOKE_ALL_MASK);
            assert_eq!(final_word & LATCH_FAULTED, 0);
            assert_ne!(final_word & LATCH_RESTORED, 0);
        }
    });
}
