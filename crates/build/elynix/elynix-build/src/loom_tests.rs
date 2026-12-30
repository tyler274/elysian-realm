//! Exhaustive Loom concurrency tests for `BuildQueue`.

use crate::queue::{BuildQueue, SlotState};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

#[test]
fn loom_build_queue_never_double_claims_slot() {
    loom::model(|| {
        let q = Arc::new(BuildQueue::<2>::new());
        let winners = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let qc = Arc::clone(&q);
            let wc = Arc::clone(&winners);
            handles.push(thread::spawn(move || {
                if qc.try_claim(0) {
                    wc.fetch_add(1, Ordering::Relaxed);
                    assert!(qc.finish(0, true));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(winners.load(Ordering::Relaxed), 1);
        assert_eq!(q.state(0), Some(SlotState::Done));
        assert_eq!(q.state(1), Some(SlotState::Ready));
    });
}

#[test]
fn loom_build_queue_finish_rejected_before_claim() {
    loom::model(|| {
        let q = Arc::new(BuildQueue::<1>::new());
        assert!(!q.finish(0, true));
        assert_eq!(q.state(0), Some(SlotState::Ready));
        assert!(q.try_claim(0));
        assert!(!q.try_claim(0));
        assert!(q.finish(0, false));
        assert_eq!(q.state(0), Some(SlotState::Failed));
    });
}
