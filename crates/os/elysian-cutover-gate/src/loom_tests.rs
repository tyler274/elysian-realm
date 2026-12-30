//! Exhaustive Loom DPOR concurrency tests for [`AtomicCutoverLatch`]
//! (`DAB-1480`, `M28.6`).

use crate::latch::{AtomicCutoverLatch, RestoreLatchState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_double_arm_has_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicCutoverLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.arm_restore_trap());
        let t2 = thread::spawn(move || l2.arm_restore_trap());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(latch.snapshot(), (RestoreLatchState::Armed, 1));
    });
}

#[test]
fn loom_enter_vfio_vs_trigger_restore_never_loses_restore() {
    loom::model(|| {
        let latch = Arc::new(AtomicCutoverLatch::new());
        let arm_ep = latch.arm_restore_trap().unwrap();

        let l_enter = Arc::clone(&latch);
        let l_restore = Arc::clone(&latch);
        let l_obs = Arc::clone(&latch);

        let t_enter = thread::spawn(move || l_enter.enter_vfio(arm_ep));
        let t_restore = thread::spawn(move || l_restore.trigger_restore());
        let t_obs = thread::spawn(move || l_obs.snapshot());

        let r_enter = t_enter.join().unwrap();
        let r_restore = t_restore.join().unwrap();
        let (seen_st, seen_ep) = t_obs.join().unwrap();

        assert_eq!(r_restore, Ok(arm_ep + 1));
        assert_eq!(latch.snapshot(), (RestoreLatchState::Restoring, arm_ep + 1));
        if seen_st == RestoreLatchState::Restoring {
            assert_eq!(seen_ep, arm_ep + 1);
        } else {
            assert_eq!(seen_ep, arm_ep);
        }
        if r_enter.is_err() {
            assert!(seen_st != RestoreLatchState::Active);
        }
    });
}

#[test]
fn loom_double_trip_fault_has_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicCutoverLatch::new());
        let arm_ep = latch.arm_restore_trap().unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.trip_fault());
        let t2 = thread::spawn(move || l2.trip_fault());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(latch.snapshot(), (RestoreLatchState::Faulted, arm_ep + 1));
    });
}
