//! Loom DPOR concurrency proofs for [`ZfsTeardownGuard`].

use loom::sync::Arc;
use loom::thread;

use crate::zfs_teardown::{DatasetState, ZfsTeardownGuard};

#[test]
fn loom_teardown_vs_concurrent_reap_single_winner() {
    loom::model(|| {
        let g = Arc::new(ZfsTeardownGuard::new());
        g.begin_teardown();

        let g1 = Arc::clone(&g);
        let g2 = Arc::clone(&g);
        let t1 = thread::spawn(move || g1.try_reap());
        let t2 = thread::spawn(move || g2.try_reap());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(usize::from(r1) + usize::from(r2), 1);
        assert_eq!(g.state(), DatasetState::Reaped);
        assert_eq!(g.active_leases(), 0);
    });
}

#[test]
fn loom_lease_drain_before_reap_zero_leak() {
    loom::model(|| {
        let g = Arc::new(ZfsTeardownGuard::new());
        assert!(g.try_acquire_lease());

        let worker = Arc::clone(&g);
        let reaper = Arc::clone(&g);
        let tw = thread::spawn(move || {
            worker.release_lease();
        });
        let tr = thread::spawn(move || {
            reaper.begin_teardown();
            reaper.try_reap()
        });

        tw.join().unwrap();
        let reaped = tr.join().unwrap();
        if !reaped {
            assert!(g.try_reap());
        }
        assert_eq!(g.active_leases(), 0);
        assert_eq!(g.state(), DatasetState::Reaped);
    });
}
