//! Loom DPOR interleaving tests for `AtomicVmmState` (`M46.5`, `DAB-1947`).

use loom::sync::Arc;
use loom::thread;

use crate::lifecycle::{AtomicVmmState, MAX_AUTH_FAILURES, VmmPhase};

#[test]
fn loom_detach_dominates_poison_and_shutdown() {
    loom::model(|| {
        let state = Arc::new(AtomicVmmState::new());
        let _ = state.mark_configured();
        let _ = state.mark_running();

        let s1 = Arc::clone(&state);
        let t1 = thread::spawn(move || {
            let _ = s1.detach_nvme();
        });

        let s2 = Arc::clone(&state);
        let t2 = thread::spawn(move || {
            let _ = s2.set_poisoned(true);
            let _ = s2.shutdown();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let final_snap = state.snapshot();
        assert_eq!(final_snap.phase, VmmPhase::Detached);
        assert!(final_snap.nvme_hot_unplugged);
        assert!(final_snap.mmio_poisoned);
        assert!(state.set_poisoned(false).is_err());
        assert!(state.shutdown().is_err());
    });
}

#[test]
fn loom_auth_failure_saturation_never_wraps() {
    loom::model(|| {
        let state = Arc::new(AtomicVmmState::new());
        let s1 = Arc::clone(&state);
        let t1 = thread::spawn(move || {
            for _ in 0..MAX_AUTH_FAILURES {
                let _ = s1.record_auth_failure();
            }
        });
        let s2 = Arc::clone(&state);
        let t2 = thread::spawn(move || {
            let _ = s2.record_auth_failure();
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let snap = state.snapshot();
        assert_eq!(snap.auth_failures, MAX_AUTH_FAILURES);
        assert!(snap.is_auth_locked());
        assert!(state.reset_auth_failures().is_err());
    });
}
