//! Exhaustive Loom DPOR concurrency test for `AtomicOracleLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicOracleLatch;

#[test]
fn loom_latch_fault_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.mark_ready();
            let _ = l1.advance_epoch();
        });
        let t2 = thread::spawn(move || {
            let s = l2.latch_fault();
            assert!(AtomicOracleLatch::is_faulted(s));
        });

        t1.join().expect("thread 1");
        t2.join().expect("thread 2");

        let final_state = latch.load();
        assert!(AtomicOracleLatch::is_faulted(final_state));
        assert!(AtomicOracleLatch::is_ready(final_state));
    });
}
