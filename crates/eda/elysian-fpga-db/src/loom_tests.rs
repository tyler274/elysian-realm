//! Loom DPOR concurrency models for `AtomicDbCommitLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::backend::AtomicDbCommitLatch;

#[test]
fn loom_db_latch_concurrent_commits_exact() {
    loom::model(|| {
        let latch = Arc::new(AtomicDbCommitLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.record_commit());
        let t2 = thread::spawn(move || l2.record_commit());
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(latch.snapshot(), (false, 2));
    });
}

#[test]
fn loom_db_latch_fault_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicDbCommitLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let faulter = thread::spawn(move || l1.latch_fault());
        let committer = thread::spawn(move || l2.record_commit());
        faulter.join().unwrap();
        committer.join().unwrap();
        assert_eq!(latch.snapshot(), (true, 1));
    });
}
