//! Loom DPOR concurrency tests for [`AtomicViewportLatch`].

use crate::latch::{AtomicViewportLatch, ViewportPhase};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_view_single_winner_mount() {
    loom::model(|| {
        let latch = Arc::new(AtomicViewportLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_transition(ViewportPhase::Mounted));
        let t2 = thread::spawn(move || l2.try_transition(ViewportPhase::Mounted));
        let wins =
            usize::from(t1.join().unwrap().is_ok()) + usize::from(t2.join().unwrap().is_ok());
        assert_eq!(wins, 1);
        assert_eq!(latch.load().epoch, 1);
    });
}

#[test]
fn loom_view_lost_surface_absorbs_streaming() {
    loom::model(|| {
        let latch = Arc::new(AtomicViewportLatch::new());
        assert!(latch.try_transition(ViewportPhase::Mounted).is_ok());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_transition(ViewportPhase::LostSurface));
        let t2 = thread::spawn(move || l2.try_transition(ViewportPhase::Streaming));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        if r1.is_ok() {
            assert_eq!(latch.load().phase, ViewportPhase::LostSurface);
            assert!(latch.try_transition(ViewportPhase::Streaming).is_err());
        } else {
            assert!(r2.is_ok());
            assert_eq!(latch.load().phase, ViewportPhase::Streaming);
        }
    });
}
