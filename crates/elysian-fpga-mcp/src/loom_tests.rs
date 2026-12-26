//! Loom DPOR concurrency proofs for `AtomicRevocationLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::policy::AtomicRevocationLatch;

#[test]
fn loom_revoke_is_absorbing_under_concurrent_epoch_bumps() {
    loom::model(|| {
        let latch = Arc::new(AtomicRevocationLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.revoke());
        let t2 = thread::spawn(move || l2.bump_epoch());
        t1.join().unwrap();
        t2.join().unwrap();
        let (revoked, epoch) = latch.snapshot();
        assert!(revoked);
        assert!(epoch >= 2);
    });
}

#[test]
fn loom_concurrent_bumps_never_lose_updates() {
    loom::model(|| {
        let latch = Arc::new(AtomicRevocationLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.bump_epoch());
        let t2 = thread::spawn(move || l2.bump_epoch());
        t1.join().unwrap();
        t2.join().unwrap();
        let (revoked, epoch) = latch.snapshot();
        assert!(!revoked);
        assert_eq!(epoch, 2);
    });
}
