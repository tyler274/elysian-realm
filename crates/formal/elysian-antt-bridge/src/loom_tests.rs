//! Loom DPOR concurrency tests for `AtomicAnttLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicAnttLatch;

#[test]
fn loom_antt_latch_fault_absorbs_and_blocks_enter() {
    loom::model(|| {
        let latch = Arc::new(AtomicAnttLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            if l1.try_enter() {
                l1.leave();
            }
        });
        let t2 = thread::spawn(move || {
            l2.trip_fault();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert!(latch.is_faulted());
        assert!(!latch.try_enter());
    });
}
