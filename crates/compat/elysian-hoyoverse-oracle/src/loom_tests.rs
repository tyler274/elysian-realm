//! Exhaustive Loom DPOR tests for `AtomicOracleLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::{
    AtomicOracleLatch, ORACLE_FAULT_BIT, ORACLE_MODE2_ARMED_BIT, ORACLE_PROFILES_MASK,
};

#[test]
fn loom_fault_absorbs_concurrent_mode2_arm() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleLatch::new());
        assert!(latch.mark_integrity_ok());
        assert!(latch.record_profile(ORACLE_PROFILES_MASK));
        assert!(latch.mark_mode1_done());

        let l1 = Arc::clone(&latch);
        let t_arm = thread::spawn(move || l1.try_arm_mode2());
        let l2 = Arc::clone(&latch);
        let t_fault = thread::spawn(move || l2.trip_fault());

        let _armed = t_arm.join().unwrap();
        let _fault = t_fault.join().unwrap();
        let final_word = latch.load();
        assert_ne!(final_word & ORACLE_FAULT_BIT, 0);
        assert!(!AtomicOracleLatch::can_accept_mode2_word(final_word));
        assert!(!latch.try_arm_mode2());
    });
}

#[test]
fn loom_mode2_arm_requires_mode1_completion() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleLatch::new());
        assert!(latch.mark_integrity_ok());
        assert!(latch.record_profile(ORACLE_PROFILES_MASK));

        let l1 = Arc::clone(&latch);
        let t_done = thread::spawn(move || l1.mark_mode1_done());
        let l2 = Arc::clone(&latch);
        let t_arm = thread::spawn(move || l2.try_arm_mode2());

        let _done = t_done.join().unwrap();
        let armed = t_arm.join().unwrap();
        let final_word = latch.load();
        if armed {
            assert!(AtomicOracleLatch::can_accept_mode2_word(final_word));
            assert_ne!(final_word & ORACLE_MODE2_ARMED_BIT, 0);
        }
    });
}
