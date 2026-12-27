//! Loom DPOR concurrency tests for `AtomicDaemonLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::session::AtomicDaemonLatch;

#[test]
fn loom_daemon_latch_fault_absorbing_with_xruns() {
    loom::model(|| {
        let latch = Arc::new(AtomicDaemonLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.set_active(true);
            l1.latch_fault();
        });
        let t2 = thread::spawn(move || {
            l2.record_xrun();
            l2.set_active(true);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, active, xruns) = latch.snapshot();
        assert!(faulted);
        assert!(!active);
        assert_eq!(xruns, 1);
    });
}
