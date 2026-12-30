//! Exhaustive Loom DPOR tests for `GpuIpcCreditGate` (`DAB-262`, `DAB-257`).

use std::sync::Arc;

use loom::model;
use loom::thread;

use crate::ipc_gate::GpuIpcCreditGate;
use crate::sandbox_jit::{AtomicJitWxToggle, JitPageState};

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

#[test]
fn jit_wx_concurrent_seal_vs_poison_is_absorbing() {
    model(|| {
        let toggle = Arc::new(AtomicJitWxToggle::new());
        let ep1 = toggle.begin_write(0).unwrap();

        let t_seal = Arc::clone(&toggle);
        let t_poison = Arc::clone(&toggle);

        let h_seal = thread::spawn(move || t_seal.seal_executable(ep1));
        let h_poison = thread::spawn(move || t_poison.poison());

        let r_seal = h_seal.join().unwrap();
        let r_poison = h_poison.join().unwrap();

        assert!(r_poison.is_ok());
        let (final_state, final_epoch) = toggle.snapshot();
        assert_eq!(final_state, JitPageState::Poisoned);
        assert!(final_epoch >= r_poison.unwrap());
        if let Ok(seal_ep) = r_seal {
            assert!(final_epoch > seal_ep);
        }
    });
}
