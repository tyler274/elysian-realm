//! Loom DPOR concurrency proofs for [`crate::broker::WorkerSessionState`].

use crate::broker::{BrokerError, WorkerSessionState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_concurrent_seq_replay_and_monotonicity() {
    loom::model(|| {
        let sess = Arc::new(WorkerSessionState::new());
        let s1 = Arc::clone(&sess);
        let s2 = Arc::clone(&sess);

        let t1 = thread::spawn(move || s1.try_consume_seq(1));
        let t2 = thread::spawn(move || s2.try_consume_seq(1));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(ok_count, 1, "exactly one thread may consume seq 1");
        assert_eq!(sess.last_seq(), 1);
    });
}

#[test]
fn loom_revocation_absorbs_concurrent_requests() {
    loom::model(|| {
        let sess = Arc::new(WorkerSessionState::new());
        let s_req = Arc::clone(&sess);
        let s_rev = Arc::clone(&sess);

        let t_rev = thread::spawn(move || {
            s_rev.revoke();
        });
        let t_req = thread::spawn(move || s_req.try_consume_seq(1));

        t_rev.join().unwrap();
        let res = t_req.join().unwrap();

        assert!(sess.is_revoked());
        match res {
            Ok(seq) => assert_eq!(seq, 1),
            Err(BrokerError::WorkerRevoked) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
        }
        // Any request issued after revocation completed must fail closed.
        assert_eq!(sess.try_consume_seq(2), Err(BrokerError::WorkerRevoked));
    });
}

#[test]
fn loom_strict_ordering_between_two_distinct_seqs() {
    loom::model(|| {
        let sess = Arc::new(WorkerSessionState::new());
        let s1 = Arc::clone(&sess);
        let s2 = Arc::clone(&sess);

        let t1 = thread::spawn(move || s1.try_consume_seq(1));
        let t2 = thread::spawn(move || s2.try_consume_seq(2));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        // Thread 2 (seq=2) must always succeed; thread 1 (seq=1) only if it runs first.
        assert_eq!(r2, Ok(2));
        if r1.is_err() {
            assert_eq!(r1, Err(BrokerError::ReplayOrOutOfOrder));
        }
        assert_eq!(sess.last_seq(), 2);
    });
}
