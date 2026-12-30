//! Loom DPOR concurrency tests for [`AtomicExtensionLatch`].

use crate::latch::{AtomicExtensionLatch, ExtensionPhase};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_ext_single_winner_sandbox() {
    loom::model(|| {
        let latch = Arc::new(AtomicExtensionLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_transition(ExtensionPhase::Sandboxed));
        let t2 = thread::spawn(move || l2.try_transition(ExtensionPhase::Sandboxed));
        let wins =
            usize::from(t1.join().unwrap().is_ok()) + usize::from(t2.join().unwrap().is_ok());
        assert_eq!(wins, 1);
        assert_eq!(latch.load().epoch, 1);
    });
}

#[test]
fn loom_ext_revoke_absorbs_active() {
    loom::model(|| {
        let latch = Arc::new(AtomicExtensionLatch::new());
        assert!(latch.try_transition(ExtensionPhase::Sandboxed).is_ok());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_transition(ExtensionPhase::Revoked));
        let t2 = thread::spawn(move || l2.try_transition(ExtensionPhase::Active));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        if r1.is_ok() {
            assert_eq!(latch.load().phase, ExtensionPhase::Revoked);
            assert!(latch.try_transition(ExtensionPhase::Active).is_err());
        } else {
            assert!(r2.is_ok());
            assert_eq!(latch.load().phase, ExtensionPhase::Active);
        }
    });
}
