//! Loom DPOR concurrency proofs for [`AtomicGateLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::domains::ReleaseGateDecision;
use crate::latch::AtomicGateLatch;

#[test]
fn loom_gate_latch_concurrent_update_vs_seal() {
    loom::model(|| {
        let latch = Arc::new(AtomicGateLatch::new());
        let ep1 = latch
            .record_decision(ReleaseGateDecision::BlockedOnHardware)
            .unwrap();

        let l1 = Arc::clone(&latch);
        let updater = thread::spawn(move || l1.record_decision(ReleaseGateDecision::Pass));

        let l2 = Arc::clone(&latch);
        let sealer = thread::spawn(move || l2.seal(ep1));

        let upd_res = updater.join().unwrap();
        let seal_res = sealer.join().unwrap();

        let final_snap = latch.snapshot();
        match (upd_res, seal_res) {
            (Ok(upd_ep), Err(_)) => {
                // Updater won first; seal saw stale epoch and failed closed.
                assert!(!final_snap.sealed);
                assert_eq!(final_snap.decision, ReleaseGateDecision::Pass);
                assert_eq!(final_snap.epoch, upd_ep);
            }
            (Err(_), Ok(sealed_snap)) => {
                // Sealer won first; decision is irreversibly frozen at BlockedOnHardware.
                assert!(final_snap.sealed);
                assert_eq!(final_snap.decision, ReleaseGateDecision::BlockedOnHardware);
                assert_eq!(final_snap.epoch, sealed_snap.epoch);
            }
            other => panic!("unexpected concurrent outcome: {other:?}"),
        }
    });
}

#[test]
fn loom_gate_latch_double_seal_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicGateLatch::new());
        let ep1 = latch.record_decision(ReleaseGateDecision::Fail).unwrap();

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.seal(ep1));

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.seal(ep1));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
        let snap = latch.snapshot();
        assert!(snap.sealed);
        assert_eq!(snap.decision, ReleaseGateDecision::Fail);
        assert_eq!(snap.epoch, ep1 + 1);
    });
}
