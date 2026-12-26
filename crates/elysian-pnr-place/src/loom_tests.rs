//! Loom DPOR concurrency proofs for `AtomicPlacementGate` (`DAB-1441`).

use alloc::sync::Arc;

use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;

use crate::gpu_contract::{AtomicPlacementGate, GATE_REVOKED_BIT};

#[test]
fn loom_revoke_prevents_subsequent_gpu_commit_and_reclaim_waits() {
    loom::model(|| {
        let gate = Arc::new(AtomicPlacementGate::new());
        let revoked_done = Arc::new(AtomicBool::new(false));
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);
        let r1 = Arc::clone(&revoked_done);
        let r2 = Arc::clone(&revoked_done);

        let worker = thread::spawn(move || {
            if let Some(epoch) = g1.try_begin_dispatch() {
                assert!(!g1.can_reclaim());
                let saw_revoked = r1.load(Ordering::Acquire);
                let committed = g1.try_commit_verified(epoch);
                if saw_revoked {
                    assert!(!committed);
                }
                g1.end_dispatch();
            }
        });

        let revoker = thread::spawn(move || {
            g2.revoke();
            r2.store(true, Ordering::Release);
            assert_ne!(g2.snapshot() & GATE_REVOKED_BIT, 0);
            assert!(g2.try_begin_dispatch().is_none());
        });

        worker.join().unwrap();
        revoker.join().unwrap();
        assert!(gate.can_reclaim());
    });
}

#[test]
fn loom_concurrent_dispatches_balance_to_zero() {
    loom::model(|| {
        let gate = Arc::new(AtomicPlacementGate::new());
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);

        let t1 = thread::spawn(move || {
            if let Some(epoch) = g1.try_begin_dispatch() {
                let _ = g1.try_commit_verified(epoch);
                g1.end_dispatch();
            }
        });
        let t2 = thread::spawn(move || {
            if let Some(epoch) = g2.try_begin_dispatch() {
                let _ = g2.try_commit_verified(epoch);
                g2.end_dispatch();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(gate.snapshot() & 0xFFFF_FFFF, 0);
    });
}
