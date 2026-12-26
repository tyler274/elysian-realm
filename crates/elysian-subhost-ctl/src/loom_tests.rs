//! Exhaustive Loom DPOR concurrency tests for [`AtomicSubhostState`]
//! (`DAB-1475`, `M28.1`).

use crate::state::{AtomicSubhostState, SubhostState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_subhost_concurrent_start_vs_trip_fault() {
    loom::model(|| {
        let latch = Arc::new(AtomicSubhostState::new());
        let ep = latch.begin_prepare().unwrap();
        latch
            .transition(SubhostState::Preparing, SubhostState::Starting, ep)
            .unwrap();

        let l_run = Arc::clone(&latch);
        let l_fault = Arc::clone(&latch);
        let l_obs = Arc::clone(&latch);

        let t_run = thread::spawn(move || {
            l_run.transition(SubhostState::Starting, SubhostState::Running, ep)
        });
        let t_fault = thread::spawn(move || l_fault.trip_fault());
        let t_obs = thread::spawn(move || l_obs.snapshot());

        let r_run = t_run.join().unwrap();
        let r_fault = t_fault.join().unwrap();
        let (seen_st, seen_ep) = t_obs.join().unwrap();

        assert_eq!(r_fault, Ok(ep + 1));
        assert_eq!(latch.snapshot(), (SubhostState::Faulted, ep + 1));
        if seen_st == SubhostState::Faulted {
            assert_eq!(seen_ep, ep + 1);
        } else {
            assert_eq!(seen_ep, ep);
        }
        if r_run.is_err() {
            assert!(seen_st != SubhostState::Running);
        }
    });
}

#[test]
fn loom_subhost_double_trip_fault_has_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicSubhostState::new());
        let ep = latch.begin_prepare().unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.trip_fault());
        let t2 = thread::spawn(move || l2.trip_fault());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(latch.snapshot(), (SubhostState::Faulted, ep + 1));
    });
}

#[test]
fn loom_subhost_pause_vs_stop_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicSubhostState::new());
        let ep = latch.begin_prepare().unwrap();
        latch
            .transition(SubhostState::Preparing, SubhostState::Starting, ep)
            .unwrap();
        latch
            .transition(SubhostState::Starting, SubhostState::Running, ep)
            .unwrap();

        let l_pause = Arc::clone(&latch);
        let l_stop = Arc::clone(&latch);

        let t_pause = thread::spawn(move || {
            l_pause.transition(SubhostState::Running, SubhostState::Paused, ep)
        });
        let t_stop = thread::spawn(move || {
            l_stop.transition(SubhostState::Running, SubhostState::Stopping, ep)
        });

        let r_pause = t_pause.join().unwrap();
        let r_stop = t_stop.join().unwrap();

        assert_ne!(r_pause.is_ok(), r_stop.is_ok());
        let (final_st, final_ep) = latch.snapshot();
        assert_eq!(final_ep, ep);
        assert!(final_st == SubhostState::Paused || final_st == SubhostState::Stopping);
    });
}
