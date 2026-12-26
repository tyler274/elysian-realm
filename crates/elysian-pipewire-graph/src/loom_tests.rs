//! Loom DPOR concurrency tests for `DoubleBufferGraphSwap` and `AtomicNodeActivation`.

use loom::sync::Arc;
use loom::thread;

use crate::graph::{AtomicNodeActivation, DoubleBufferGraphSwap};

#[test]
fn loom_node_activation_fault_absorbing() {
    loom::model(|| {
        let node = Arc::new(AtomicNodeActivation::new());
        let n1 = Arc::clone(&node);
        let n2 = Arc::clone(&node);

        let t1 = thread::spawn(move || {
            n1.set_active(true);
            n1.latch_fault();
        });
        let t2 = thread::spawn(move || {
            n2.set_active(true);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, active, epoch) = node.snapshot();
        assert!(faulted);
        assert!(!active);
        assert_eq!(epoch, 3);
    });
}

#[test]
fn loom_double_buffer_swap_valid_slot() {
    loom::model(|| {
        let swap = Arc::new(DoubleBufferGraphSwap::new());
        let s1 = Arc::clone(&swap);
        let s2 = Arc::clone(&swap);

        let t1 = thread::spawn(move || s1.publish_staging());
        let t2 = thread::spawn(move || s2.active_slot());

        let pub_slot = t1.join().unwrap();
        let obs_slot = t2.join().unwrap();
        assert!(pub_slot <= 1);
        assert!(obs_slot <= 1);
        assert_eq!(swap.active_slot(), 1);
    });
}
