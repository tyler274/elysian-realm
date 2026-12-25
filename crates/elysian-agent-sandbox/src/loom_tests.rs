//! Loom DPOR concurrency tests for [`crate::lease::WorkerLease`].

use loom::sync::Arc;
use loom::thread;

use crate::config::ContainmentTier;
use crate::lease::{LeasePhase, WorkerLease};

#[test]
fn loom_concurrent_spawn_single_winner() {
    loom::model(|| {
        let lease = Arc::new(WorkerLease::new(1));
        let l1 = Arc::clone(&lease);
        let l2 = Arc::clone(&lease);

        let t1 = thread::spawn(move || l1.try_begin_spawn(ContainmentTier::MicroVm).is_ok());
        let t2 = thread::spawn(move || l2.try_begin_spawn(ContainmentTier::Vtl1).is_ok());

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();
        assert_eq!((w1 as u8) + (w2 as u8), 1);
        assert_eq!(lease.load().phase, LeasePhase::Spawning);
    });
}

#[test]
fn loom_checkpoint_vs_reap_linearizable() {
    loom::model(|| {
        let lease = Arc::new(WorkerLease::new(2));
        lease.try_begin_spawn(ContainmentTier::MicroVm).unwrap();
        lease.finish_spawn().unwrap();

        let l1 = Arc::clone(&lease);
        let l2 = Arc::clone(&lease);
        let t1 = thread::spawn(move || l1.try_begin_checkpoint().is_ok());
        let t2 = thread::spawn(move || l2.try_begin_reap().is_ok());

        let cp = t1.join().unwrap();
        let rp = t2.join().unwrap();
        assert_eq!((cp as u8) + (rp as u8), 1);
    });
}

#[test]
fn loom_reap_vs_finish_spawn_cannot_dodge_reap() {
    loom::model(|| {
        let lease = Arc::new(WorkerLease::new(3));
        lease.try_begin_spawn(ContainmentTier::Ns).unwrap();

        let l1 = Arc::clone(&lease);
        let l2 = Arc::clone(&lease);
        let t1 = thread::spawn(move || l1.finish_spawn());
        let t2 = thread::spawn(move || l2.try_begin_reap());

        let _ = t1.join().unwrap();
        let reaped = t2.join().unwrap();
        assert!(
            reaped.is_ok(),
            "single-CAS try_begin_reap must never miss Spawning->Active"
        );
        assert_eq!(lease.finish_reap().unwrap().phase, LeasePhase::Reaped);
    });
}
