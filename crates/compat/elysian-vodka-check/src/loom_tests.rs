//! Loom DPOR concurrency tests for [`crate::gui_launch::AtomicProfileSwitchLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::gui_launch::{AtomicProfileSwitchLatch, ProfileSwitchError};

#[test]
fn loom_profile_switch_latch_monotonic_and_linearizable() {
    loom::model(|| {
        let latch = Arc::new(AtomicProfileSwitchLatch::new(0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.switch_profile(1));
        let t2 = thread::spawn(move || l2.switch_profile(2));

        let r1 = t1.join().unwrap().unwrap();
        let r2 = t2.join().unwrap().unwrap();

        assert_ne!(r1.0, r2.0);
        assert!(matches!((r1.0, r2.0), (1, 2) | (2, 1)));
        let (final_gen, final_slot) = latch.current();
        assert_eq!(final_gen, 2);
        assert!(final_slot == 1 || final_slot == 2);
        if r1.0 == 2 {
            assert_eq!(final_slot, 1);
        } else {
            assert_eq!(final_slot, 2);
        }
    });
}

#[test]
fn loom_profile_switch_latch_same_slot_single_bump() {
    loom::model(|| {
        let latch = Arc::new(AtomicProfileSwitchLatch::new(0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.switch_profile(7));
        let t2 = thread::spawn(move || l2.switch_profile(7));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        match (r1, r2) {
            (Ok((1, 7)), Err(ProfileSwitchError::Unchanged))
            | (Err(ProfileSwitchError::Unchanged), Ok((1, 7))) => {}
            other => panic!("unexpected concurrent same-slot outcomes: {other:?}"),
        }
        assert_eq!(latch.current(), (1, 7));
    });
}
