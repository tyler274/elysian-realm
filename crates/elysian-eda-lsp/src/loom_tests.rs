//! Loom DPOR concurrency tests for [`AtomicLspQueryLatch`].

use crate::latch::{AtomicLspQueryLatch, LspQueryPhase};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_lsp_single_winner_index() {
    loom::model(|| {
        let latch = Arc::new(AtomicLspQueryLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_transition(LspQueryPhase::Indexing));
        let t2 = thread::spawn(move || l2.try_transition(LspQueryPhase::Indexing));
        let wins =
            usize::from(t1.join().unwrap().is_ok()) + usize::from(t2.join().unwrap().is_ok());
        assert_eq!(wins, 1);
        assert_eq!(latch.load().epoch, 1);
    });
}

#[test]
fn loom_lsp_cancel_absorbs_ready() {
    loom::model(|| {
        let latch = Arc::new(AtomicLspQueryLatch::new());
        assert!(latch.try_transition(LspQueryPhase::Indexing).is_ok());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.try_transition(LspQueryPhase::Cancelled));
        let t2 = thread::spawn(move || l2.try_transition(LspQueryPhase::Ready));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        if r1.is_ok() {
            assert_eq!(latch.load().phase, LspQueryPhase::Cancelled);
            assert!(latch.try_transition(LspQueryPhase::Ready).is_err());
        } else {
            assert!(r2.is_ok());
            assert_eq!(latch.load().phase, LspQueryPhase::Ready);
        }
    });
}
