//! Exhaustive Loom DPOR concurrency tests for [`AtomicTransportFence`].

use loom::sync::Arc;
use loom::thread;

use crate::topology::{AtomicTransportFence, TransportError};

#[test]
fn loom_revoke_before_reclaim_never_allows_uaf() {
    loom::model(|| {
        let fence = Arc::new(AtomicTransportFence::new());
        let f_rpc = Arc::clone(&fence);
        let f_rev = Arc::clone(&fence);

        let t_rpc = thread::spawn(move || match f_rpc.try_enter_rpc() {
            Ok(()) => {
                // While RPC is active, fence must never report reclaim-safe.
                assert!(!f_rpc.can_reclaim());
                f_rpc.exit_rpc();
            }
            Err(TransportError::FenceRevoked) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
        });
        let t_rev = thread::spawn(move || {
            f_rev.revoke();
            assert!(f_rev.is_revoked());
        });

        t_rpc.join().unwrap();
        t_rev.join().unwrap();
        assert!(fence.can_reclaim());
        assert_eq!(fence.try_enter_rpc(), Err(TransportError::FenceRevoked));
    });
}

#[test]
fn loom_concurrent_rpcs_balance_to_zero() {
    loom::model(|| {
        let fence = Arc::new(AtomicTransportFence::new());
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let t1 = thread::spawn(move || {
            if f1.try_enter_rpc().is_ok() {
                f1.exit_rpc();
            }
        });
        let t2 = thread::spawn(move || {
            if f2.try_enter_rpc().is_ok() {
                f2.exit_rpc();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(fence.active_rpcs(), 0);
        assert!(!fence.is_revoked());
        assert!(!fence.can_reclaim());
    });
}
