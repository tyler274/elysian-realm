//! Loom DPOR concurrency checks for [`crate::AtomicUefiLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::AtomicUefiLatch;

#[test]
fn loom_exit_boot_services_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicUefiLatch::new(5));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let h1 = thread::spawn(move || l1.try_exit(5));
        let h2 = thread::spawn(move || l2.try_exit(5));
        let a = h1.join().expect("t1");
        let b = h2.join().expect("t2");
        assert_ne!(a, b);
        assert_eq!(latch.snapshot(), (false, true, 5));
        assert!(!latch.set_map_key(6));
    });
}
