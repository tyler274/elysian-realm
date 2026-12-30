//! Loom DPOR exhaustive concurrency tests for timeline semaphore signaling
//! and CUDA stream-event visibility.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

#[test]
fn loom_timeline_semaphore_concurrent_signals_monotonic() {
    loom::model(|| {
        let sem = Arc::new(AtomicU64::new(0));
        let s1 = Arc::clone(&sem);
        let s2 = Arc::clone(&sem);

        let t1 = thread::spawn(move || s1.fetch_max(4, Ordering::AcqRel));
        let t2 = thread::spawn(move || s2.fetch_max(9, Ordering::AcqRel));

        let mid = sem.load(Ordering::Acquire);
        assert!(mid == 0 || mid == 4 || mid == 9);
        t1.join().unwrap();
        t2.join().unwrap();
        let end = sem.load(Ordering::Acquire);
        assert!(end >= mid);
        assert_eq!(end, 9);
    });
}

#[test]
fn loom_cuda_stream_event_publish_observe() {
    loom::model(|| {
        let payload = Arc::new(AtomicU64::new(0));
        let event_done = Arc::new(AtomicU64::new(0));

        let p_prod = Arc::clone(&payload);
        let e_prod = Arc::clone(&event_done);
        let p_cons = Arc::clone(&payload);
        let e_cons = Arc::clone(&event_done);

        let prod = thread::spawn(move || {
            p_prod.store(42, Ordering::Release);
            e_prod.store(1, Ordering::Release);
        });
        let cons = thread::spawn(move || {
            if e_cons.load(Ordering::Acquire) == 1 {
                assert_eq!(p_cons.load(Ordering::Acquire), 42);
            }
        });

        prod.join().unwrap();
        cons.join().unwrap();
        assert_eq!(event_done.load(Ordering::Acquire), 1);
        assert_eq!(payload.load(Ordering::Acquire), 42);
    });
}
