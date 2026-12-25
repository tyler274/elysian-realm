//! Loom DPOR concurrency tests for [`crate::runner::AtomicRunnerFence`].

use std::sync::Arc;

use loom::thread;

use crate::runner::{
    AtomicRunnerFence, EVENT_BOOTED, EVENT_CANCEL, EVENT_CLEANUP_COMPLETED, EVENT_CLEANUP_FAILED,
    EVENT_JOB_EXITED, EVENT_PROVISION, STATE_CLEANING_UP, STATE_TORN_DOWN,
};

#[test]
fn loom_runner_fence_cancel_and_teardown_absorbing() {
    loom::model(|| {
        let fence = Arc::new(AtomicRunnerFence::new());
        let (_, _, e1) = fence.transition(EVENT_PROVISION).expect("provision");
        let (_, _, e2) = fence.transition(EVENT_BOOTED).expect("booted");
        assert!(e2 > e1);

        let f_cancel = Arc::clone(&fence);
        let t_cancel = thread::spawn(move || {
            let res = f_cancel.transition(EVENT_CANCEL);
            assert!(res.is_ok());
            let (_, cancelled, _) = f_cancel.load();
            assert!(cancelled);
        });

        let f_exit = Arc::clone(&fence);
        let t_exit = thread::spawn(move || {
            let (st, _, _) = f_exit.transition(EVENT_JOB_EXITED).expect("job exited");
            assert_eq!(st, STATE_CLEANING_UP);
        });

        t_cancel.join().expect("cancel join");
        t_exit.join().expect("exit join");

        let (mid_state, mid_cancelled, mid_epoch) = fence.load();
        assert_eq!(mid_state, STATE_CLEANING_UP);
        assert!(mid_cancelled);
        assert!(mid_epoch > e2);

        let (final_state, final_cancelled, final_epoch) = fence
            .transition(EVENT_CLEANUP_COMPLETED)
            .expect("cleanup complete");
        assert_eq!(final_state, STATE_TORN_DOWN);
        assert!(final_cancelled);
        assert!(final_epoch > mid_epoch);
        assert!(fence.transition(EVENT_PROVISION).is_err());
    });
}

#[test]
fn loom_runner_fence_cleanup_retry_retains_until_torn_down() {
    loom::model(|| {
        let fence = Arc::new(AtomicRunnerFence::new());
        fence.transition(EVENT_PROVISION).expect("provision");
        fence.transition(EVENT_BOOTED).expect("booted");
        fence.transition(EVENT_JOB_EXITED).expect("job exited");

        let f_fail = Arc::clone(&fence);
        let t_fail = thread::spawn(move || {
            if let Ok((st, _, _)) = f_fail.transition(EVENT_CLEANUP_FAILED) {
                assert_eq!(st, STATE_CLEANING_UP);
            }
        });

        let f_cancel = Arc::clone(&fence);
        let t_cancel = thread::spawn(move || {
            let (st, cancelled, _) = f_cancel.transition(EVENT_CANCEL).expect("cancel");
            assert!(cancelled);
            assert!(st == STATE_CLEANING_UP || st == STATE_TORN_DOWN);
        });

        t_fail.join().expect("fail join");
        t_cancel.join().expect("cancel join");

        let (st, cancelled, _) = fence.load();
        assert_eq!(st, STATE_CLEANING_UP);
        assert!(cancelled);
    });
}

#[test]
fn loom_webhook_accept_fence_single_winner() {
    use crate::auth::WebhookAcceptFence;

    loom::model(|| {
        let fence = Arc::new(WebhookAcceptFence::new(7));
        let f1 = Arc::clone(&fence);
        let f2 = Arc::clone(&fence);

        let t1 = thread::spawn(move || f1.try_claim_delivery(7));
        let t2 = thread::spawn(move || f2.try_claim_delivery(7));

        let r1 = t1.join().expect("t1 join");
        let r2 = t2.join().expect("t2 join");
        match (r1, r2) {
            (Some(8), None) | (None, Some(8)) => {}
            other => panic!("expected single winner claiming delivery 8, got {other:?}"),
        }
        assert_eq!(fence.current_epoch(), 8);
    });
}
