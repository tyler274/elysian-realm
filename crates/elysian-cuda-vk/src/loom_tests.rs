//! Loom DPOR concurrency tests for context stack push/pop and lock ordering
//! between the runtime state lock (`rt`) and ML graph/managed-memory lock (`ml`).

use loom::sync::{Arc, Mutex};
use loom::thread;

/// Canonical lock ordering invariant: always acquire `rt` before `ml`.
#[derive(Default)]
struct DualState {
    ctx_stack: Vec<u64>,
    current_ctx: u64,
    capture_active: bool,
    capturing_stream: u64,
    graphs_created: u64,
}

#[test]
fn loom_ctx_stack_push_pop_preserves_depth_invariant() {
    loom::model(|| {
        let state = Arc::new(Mutex::new(DualState {
            current_ctx: 1,
            ..Default::default()
        }));

        let s1 = Arc::clone(&state);
        let t1 = thread::spawn(move || {
            let mut g = s1.lock().unwrap();
            let prev = g.current_ctx;
            g.ctx_stack.push(prev);
            g.current_ctx = 2;
            let restored = g.ctx_stack.pop().unwrap();
            g.current_ctx = restored;
        });

        let s2 = Arc::clone(&state);
        let t2 = thread::spawn(move || {
            let mut g = s2.lock().unwrap();
            let prev = g.current_ctx;
            g.ctx_stack.push(prev);
            g.current_ctx = 3;
            let restored = g.ctx_stack.pop().unwrap();
            g.current_ctx = restored;
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let g = state.lock().unwrap();
        assert!(g.ctx_stack.is_empty());
        assert_eq!(g.current_ctx, 1);
    });
}

#[test]
fn loom_rt_then_ml_lock_order_no_deadlock_or_double_capture() {
    loom::model(|| {
        let rt_lock = Arc::new(Mutex::new(0u64));
        let ml_lock = Arc::new(Mutex::new(DualState::default()));

        let rt1 = Arc::clone(&rt_lock);
        let ml1 = Arc::clone(&ml_lock);
        let t1 = thread::spawn(move || {
            let mut rt = rt1.lock().unwrap();
            let mut ml = ml1.lock().unwrap();
            if !ml.capture_active {
                ml.capture_active = true;
                ml.capturing_stream = 10;
                *rt += 1;
                ml.capture_active = false;
                ml.capturing_stream = 0;
                ml.graphs_created += 1;
            }
        });

        let rt2 = Arc::clone(&rt_lock);
        let ml2 = Arc::clone(&ml_lock);
        let t2 = thread::spawn(move || {
            let mut rt = rt2.lock().unwrap();
            let mut ml = ml2.lock().unwrap();
            if !ml.capture_active {
                ml.capture_active = true;
                ml.capturing_stream = 20;
                *rt += 1;
                ml.capture_active = false;
                ml.capturing_stream = 0;
                ml.graphs_created += 1;
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let rt = rt_lock.lock().unwrap();
        let ml = ml_lock.lock().unwrap();
        assert!(!ml.capture_active);
        assert_eq!(ml.capturing_stream, 0);
        assert_eq!(*rt, 2);
        assert_eq!(ml.graphs_created, 2);
    });
}

#[test]
fn loom_driver_version_cache_consistent() {
    use loom::sync::atomic::{AtomicI32, Ordering};
    loom::model(|| {
        let cache = Arc::new(AtomicI32::new(0));
        let c1 = Arc::clone(&cache);
        let c2 = Arc::clone(&cache);
        let t1 = thread::spawn(move || {
            let v = c1.load(Ordering::Acquire);
            if v == 0 {
                c1.store(13050, Ordering::Release);
                13050
            } else {
                v
            }
        });
        let t2 = thread::spawn(move || {
            let v = c2.load(Ordering::Acquire);
            if v == 0 {
                c2.store(13050, Ordering::Release);
                13050
            } else {
                v
            }
        });
        assert_eq!(t1.join().unwrap(), 13050);
        assert_eq!(t2.join().unwrap(), 13050);
        assert_eq!(cache.load(Ordering::Acquire), 13050);
    });
}

#[test]
fn loom_nvml_refcount_balanced_acquire_release() {
    use crate::abi_libs::NvmlRefcount;

    loom::model(|| {
        let rc = Arc::new(NvmlRefcount::new());
        let r1 = Arc::clone(&rc);
        let r2 = Arc::clone(&rc);

        let t1 = thread::spawn(move || {
            assert!(r1.acquire().is_some());
            assert!(r1.is_initialized());
            assert!(r1.release().is_some());
        });
        let t2 = thread::spawn(move || {
            assert!(r2.acquire().is_some());
            assert!(r2.is_initialized());
            assert!(r2.release().is_some());
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(rc.count(), 0);
        assert!(!rc.is_initialized());
        assert_eq!(rc.release(), None);
    });
}

#[test]
fn loom_monotonic_handle_gen_unique_and_nonzero() {
    use crate::abi_libs::MonotonicHandleGen;

    loom::model(|| {
        let id_gen = Arc::new(MonotonicHandleGen::new());
        let g1 = Arc::clone(&id_gen);
        let g2 = Arc::clone(&id_gen);

        let t1 = thread::spawn(move || g1.alloc().unwrap());
        let t2 = thread::spawn(move || g2.alloc().unwrap());

        let id1 = t1.join().unwrap();
        let id2 = t2.join().unwrap();
        assert_ne!(id1, 0);
        assert_ne!(id2, 0);
        assert_ne!(id1, id2);
        assert!(matches!((id1, id2), (1, 2) | (2, 1)));
    });
}

#[test]
fn loom_per_thread_default_stream_isolation() {
    use crate::abi_export_table::{PerThreadStreamTracker, StreamKind, resolve_stream_id};

    loom::model(|| {
        let tracker = Arc::new(PerThreadStreamTracker::new());
        let t_a = Arc::clone(&tracker);
        let t_b = Arc::clone(&tracker);

        let j1 = thread::spawn(move || {
            let slot = t_a.alloc_thread_slot().unwrap();
            let _ = t_a.bump_legacy_epoch();
            (
                slot,
                resolve_stream_id(StreamKind::PerThreadDefault, slot),
                resolve_stream_id(StreamKind::LegacyDefault, slot),
            )
        });
        let j2 = thread::spawn(move || {
            let slot = t_b.alloc_thread_slot().unwrap();
            let _ = t_b.bump_legacy_epoch();
            (
                slot,
                resolve_stream_id(StreamKind::PerThreadDefault, slot),
                resolve_stream_id(StreamKind::LegacyDefault, slot),
            )
        });

        let (s1, ptds1, legacy1) = j1.join().unwrap();
        let (s2, ptds2, legacy2) = j2.join().unwrap();
        assert_ne!(s1, s2);
        assert_ne!(ptds1, ptds2);
        assert_ne!(ptds1, 0);
        assert_ne!(ptds2, 0);
        assert_eq!(legacy1, 0);
        assert_eq!(legacy2, 0);
        assert_eq!(tracker.legacy_epoch(), 2);
    });
}
