//! Loom DPOR concurrency proofs for `AtomicSessionGate`.

use loom::sync::Arc;
use loom::thread;

use crate::policy::DelegateError;
use crate::session::{AtomicSessionGate, SessionPhase};

#[test]
fn loom_session_clone_cap_never_exceeded() {
    loom::model(|| {
        let gate = Arc::new(AtomicSessionGate::new());
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);
        let t1 = thread::spawn(move || g1.create_clone(1));
        let t2 = thread::spawn(move || g2.create_clone(1));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
        let (phase, ep, active) = gate.snapshot();
        assert_eq!(phase, SessionPhase::Cloned);
        assert_eq!(ep, 1);
        assert_eq!(active, 1);
    });
}

#[test]
fn loom_session_revoke_is_absorbing_against_mount() {
    loom::model(|| {
        let gate = Arc::new(AtomicSessionGate::new());
        let (ep, _) = gate.create_clone(2).unwrap();
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);
        let t_mount = thread::spawn(move || g1.mount_session(ep));
        let t_revoke = thread::spawn(move || g2.revoke());
        let res = t_mount.join().unwrap();
        t_revoke.join().unwrap();
        assert_eq!(gate.snapshot().0, SessionPhase::Revoked);
        assert!(matches!(
            res,
            Ok(()) | Err(DelegateError::InvalidTransition)
        ));
        assert_eq!(gate.create_clone(2), Err(DelegateError::InvalidTransition));
    });
}
