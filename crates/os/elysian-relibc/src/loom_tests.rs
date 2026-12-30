//! Loom DPOR concurrency proofs for `elysian-relibc` `pthread` primitives.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::pthread_futex::{PthreadMutexWord, PthreadOnceWord};

/// Proves `PthreadOnceWord` runs the initializer **exactly once** under all
/// thread interleavings.
#[test]
fn loom_pthread_once_executes_exactly_once() {
    loom::model(|| {
        let once = Arc::new(PthreadOnceWord::new());
        let runs = Arc::new(AtomicUsize::new(0));

        let o1 = Arc::clone(&once);
        let r1 = Arc::clone(&runs);
        let t1 = thread::spawn(move || {
            if o1.begin_once() == Ok(true) {
                r1.fetch_add(1, Ordering::AcqRel);
                o1.finish_once();
            }
        });

        let o2 = Arc::clone(&once);
        let r2 = Arc::clone(&runs);
        let t2 = thread::spawn(move || {
            if o2.begin_once() == Ok(true) {
                r2.fetch_add(1, Ordering::AcqRel);
                o2.finish_once();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert!(once.is_done());
        assert_eq!(runs.load(Ordering::Acquire), 1);
    });
}

/// Proves `PthreadMutexWord::try_lock` enforces strict mutual exclusion.
#[test]
fn loom_pthread_mutex_mutual_exclusion() {
    loom::model(|| {
        let m = Arc::new(PthreadMutexWord::new());
        let in_cs = Arc::new(AtomicUsize::new(0));

        let m1 = Arc::clone(&m);
        let c1 = Arc::clone(&in_cs);
        let t1 = thread::spawn(move || {
            if m1.try_lock().is_ok() {
                assert_eq!(c1.fetch_add(1, Ordering::AcqRel), 0);
                c1.fetch_sub(1, Ordering::AcqRel);
                let _ = m1.unlock();
            }
        });

        let m2 = Arc::clone(&m);
        let c2 = Arc::clone(&in_cs);
        let t2 = thread::spawn(move || {
            if m2.try_lock().is_ok() {
                assert_eq!(c2.fetch_add(1, Ordering::AcqRel), 0);
                c2.fetch_sub(1, Ordering::AcqRel);
                let _ = m2.unlock();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(in_cs.load(Ordering::Acquire), 0);
        assert_eq!(m.load(), 0);
    });
}
