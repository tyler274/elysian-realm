//! Loom DPOR interleaving tests for `AtomicVmmParityState` (`M46.6`, `DAB-1948`).

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicVmmParityState;

#[test]
fn loom_parity_detach_and_pflash_lock_are_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicVmmParityState::new());
        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.detach_all();
        });
        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || {
            let _ = l2.lock_pflash();
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let snap = latch.snapshot();
        assert!(snap.gfx_detached);
        assert!(snap.xhci_detached);
        assert!(snap.pflash_locked);
        assert!(snap.epoch >= 1);
    });
}

#[test]
fn loom_audit_failure_sticky_with_detach() {
    loom::model(|| {
        let latch = Arc::new(AtomicVmmParityState::new());
        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.record_audit_failure();
        });
        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || {
            let _ = l2.detach_all();
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let snap = latch.snapshot();
        assert!(snap.audit_failed);
        assert!(snap.gfx_detached);
        assert!(snap.xhci_detached);
        assert_eq!(latch.record_audit_failure().epoch, snap.epoch);
    });
}
