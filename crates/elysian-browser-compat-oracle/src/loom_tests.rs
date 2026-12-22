//! Exhaustive Loom DPOR tests for `GpuIpcCreditGate` (`DAB-262`, `DAB-257`).

use std::sync::Arc;

use loom::model;
use loom::thread;

use crate::ipc_gate::GpuIpcCreditGate;

#[test]
fn revoke_drains_and_blocks_future_acquires() {
    model(|| {
        let gate = Arc::new(GpuIpcCreditGate::new(2));
        let g_acq = Arc::clone(&gate);
        let g_rev = Arc::clone(&gate);

        let h_rev = thread::spawn(move || {
            g_rev.revoke();
        });
        let h_acq = thread::spawn(move || {
            let _ = g_acq.try_acquire();
        });

        h_rev.join().unwrap();
        h_acq.join().unwrap();

        assert_eq!(gate.available_credits(), 0);
        assert!(!gate.try_acquire());
    });
}

#[test]
fn concurrent_acquires_never_exceed_initial_credits() {
    model(|| {
        let gate = Arc::new(GpuIpcCreditGate::new(1));
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);

        let h1 = thread::spawn(move || usize::from(g1.try_acquire()));
        let h2 = thread::spawn(move || usize::from(g2.try_acquire()));

        let total = h1.join().unwrap() + h2.join().unwrap();
        assert_eq!(total, 1);
        assert_eq!(gate.available_credits(), 0);
    });
}
