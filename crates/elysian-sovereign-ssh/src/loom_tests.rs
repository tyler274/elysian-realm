//! Loom DPOR concurrency proofs for `AtomicSshSessionLatch` (`DAB-522`).

use alloc::sync::Arc;

use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;

use crate::session::{AtomicSshSessionLatch, REVOKED_BIT};

#[test]
fn loom_revoke_prevents_channel_open_and_reclaim_waits() {
    loom::model(|| {
        let latch = Arc::new(AtomicSshSessionLatch::new());
        assert!(latch.mark_authenticated());
        let revoked_done = Arc::new(AtomicBool::new(false));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let r1 = Arc::clone(&revoked_done);
        let r2 = Arc::clone(&revoked_done);

        let client = thread::spawn(move || {
            let saw_revoked = r1.load(Ordering::Acquire);
            let opened = l1.try_open_channel();
            if saw_revoked {
                assert!(!opened);
            }
            if opened {
                assert!(!l1.can_reclaim());
                l1.close_channel();
            }
        });

        let revoker = thread::spawn(move || {
            l2.revoke();
            r2.store(true, Ordering::Release);
            assert_ne!(l2.snapshot() & REVOKED_BIT, 0);
            assert!(!l2.try_open_channel());
        });

        client.join().unwrap();
        revoker.join().unwrap();
        assert!(latch.can_reclaim());
    });
}

#[test]
fn loom_concurrent_channel_open_close_balances() {
    loom::model(|| {
        let latch = Arc::new(AtomicSshSessionLatch::new());
        assert!(latch.mark_authenticated());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            if l1.try_open_channel() {
                l1.close_channel();
            }
        });
        let t2 = thread::spawn(move || {
            if l2.try_open_channel() {
                l2.close_channel();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(latch.snapshot() & 0xFFFF_FFFF, 0);
    });
}
