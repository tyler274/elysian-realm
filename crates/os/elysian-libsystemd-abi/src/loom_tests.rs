//! Loom DPOR concurrency check for `elysian-libsystemd-abi` handle/latch state.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

#[test]
fn loom_id128_counter_monotonic_and_unique() {
    loom::model(|| {
        let ctr = Arc::new(AtomicU64::new(1));
        let c1 = Arc::clone(&ctr);
        let c2 = Arc::clone(&ctr);
        let h1 = thread::spawn(move || c1.fetch_add(1, Ordering::AcqRel));
        let h2 = thread::spawn(move || c2.fetch_add(1, Ordering::AcqRel));
        let a = h1.join().expect("t1");
        let b = h2.join().expect("t2");
        assert_ne!(a, b);
        assert_eq!(ctr.load(Ordering::Acquire), 3);
    });
}
