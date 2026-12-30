//! Exhaustive Loom DPOR concurrency tests for [`AtomicTbSlot`] epoch
//! invalidation, `W^X` ordering, and ABA safety (`DAB-285`).

use crate::tb_cache::{AtomicTbSlot, TbState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_tb_slot_concurrent_invalidate_vs_reader_never_wx_or_stale() {
    loom::model(|| {
        let slot = Arc::new(AtomicTbSlot::new());
        let ep1 = slot.begin_compile().unwrap();
        assert_eq!(ep1, 1);
        slot.publish_executable(ep1).unwrap();

        let s_inv = Arc::clone(&slot);
        let s_rdr = Arc::clone(&slot);

        let invalidator = thread::spawn(move || {
            let inv_ep = s_inv.begin_invalidate(ep1).unwrap();
            assert_eq!(inv_ep, 2);
            s_inv.finish_reclaim(inv_ep).unwrap();
            inv_ep
        });

        let reader = thread::spawn(move || s_rdr.snapshot());

        let inv_ep = invalidator.join().unwrap();
        let (seen_state, seen_ep) = reader.join().unwrap();

        assert!(seen_state.wx_perm().satisfies_wx());
        if seen_state == TbState::Executable {
            assert_eq!(seen_ep, ep1);
        } else {
            assert!(seen_ep >= inv_ep);
        }
        assert_eq!(slot.snapshot(), (TbState::Reclaimable, inv_ep));
    });
}

#[test]
fn loom_tb_slot_double_invalidate_has_single_winner() {
    loom::model(|| {
        let slot = Arc::new(AtomicTbSlot::new());
        let ep = slot.begin_compile().unwrap();
        slot.publish_executable(ep).unwrap();

        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);

        let t1 = thread::spawn(move || s1.begin_invalidate(ep));
        let t2 = thread::spawn(move || s2.begin_invalidate(ep));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        // Exactly one thread transitions Executable -> Invalidating.
        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(slot.snapshot(), (TbState::Invalidating, ep + 1));
    });
}
