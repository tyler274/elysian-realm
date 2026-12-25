//! Exhaustive Loom DPOR concurrency tests for [`AtomicL2VcpuLatch`] (`DAB-608`).

use crate::vcpu_latch::{AtomicL2VcpuLatch, L2VcpuState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_l2_vcpu_concurrent_enter_vs_trip_fault() {
    loom::model(|| {
        let latch = Arc::new(AtomicL2VcpuLatch::new());
        let ep = latch.activate().unwrap();

        let l_enter = Arc::clone(&latch);
        let l_fault = Arc::clone(&latch);
        let l_obs = Arc::clone(&latch);

        let t_enter = thread::spawn(move || l_enter.enter_guest(ep));
        let t_fault = thread::spawn(move || l_fault.trip_fault());
        let t_obs = thread::spawn(move || l_obs.snapshot());

        let r_enter = t_enter.join().unwrap();
        let r_fault = t_fault.join().unwrap();
        let (seen_st, seen_ep) = t_obs.join().unwrap();

        assert_eq!(r_fault, Ok(ep + 1));
        assert_eq!(latch.snapshot(), (L2VcpuState::Faulted, ep + 1));
        if seen_st == L2VcpuState::Faulted {
            assert_eq!(seen_ep, ep + 1);
        } else {
            assert_eq!(seen_ep, ep);
        }
        if r_enter.is_err() {
            assert!(seen_st != L2VcpuState::Running);
        }
    });
}

#[test]
fn loom_l2_vcpu_double_trip_fault_has_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicL2VcpuLatch::new());
        let ep = latch.activate().unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.trip_fault());
        let t2 = thread::spawn(move || l2.trip_fault());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(latch.snapshot(), (L2VcpuState::Faulted, ep + 1));
    });
}
