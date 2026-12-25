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
