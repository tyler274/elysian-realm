//! Loom DPOR concurrency verification for [`AtomicDepEpoch`].

use std::sync::Arc;

use loom::thread;

use crate::latch::AtomicDepEpoch;

#[test]
fn loom_dep_epoch_revision_hits_and_absorbing_fault() {
    loom::model(|| {
        let epoch = Arc::new(AtomicDepEpoch::new(0, 0));
        let e1 = Arc::clone(&epoch);
        let e2 = Arc::clone(&epoch);
        let t1 = thread::spawn(move || {
            let _ = e1.advance_revision();
            let _ = e1.record_cache_hit();
        });
        let t2 = thread::spawn(move || {
            let _ = e2.record_cache_hit();
            let _ = e2.latch_fault();
        });
        t1.join().expect("t1");
        t2.join().expect("t2");
        let (rev, hits, faulted) = epoch.snapshot();
        assert_eq!(rev, 1);
        assert_eq!(hits, 2);
        assert!(faulted);
        assert!(epoch.is_faulted());
    });
}
