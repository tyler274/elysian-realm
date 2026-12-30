//! Loom DPOR concurrency proofs for `AtomicIrSessionGate`.

use crate::ir::{AtomicIrSessionGate, IR_GATE_POISON_BIT};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

#[test]
fn loom_ir_gate_never_exceeds_budget() {
    loom::model(|| {
        let gate = Arc::new(AtomicIrSessionGate::new(1));
        let granted = Arc::new(AtomicUsize::new(0));

        let g1 = Arc::clone(&gate);
        let c1 = Arc::clone(&granted);
        let t1 = thread::spawn(move || {
            if g1.try_alloc_module_id().is_ok() {
                c1.fetch_add(1, Ordering::SeqCst);
            }
        });

        let g2 = Arc::clone(&gate);
        let c2 = Arc::clone(&granted);
        let t2 = thread::spawn(move || {
            if g2.try_alloc_module_id().is_ok() {
                c2.fetch_add(1, Ordering::SeqCst);
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(granted.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn loom_ir_gate_poison_blocks_alloc() {
    loom::model(|| {
        let gate = Arc::new(AtomicIrSessionGate::new(4));
        let g1 = Arc::clone(&gate);
        let t1 = thread::spawn(move || {
            g1.poison();
        });

        let g2 = Arc::clone(&gate);
        let t2 = thread::spawn(move || {
            let _ = g2.try_alloc_module_id();
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_ne!(gate.load() & IR_GATE_POISON_BIT, 0);
        assert!(gate.try_alloc_module_id().is_err());
    });
}
