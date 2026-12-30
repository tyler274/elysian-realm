//! Loom DPOR concurrency proofs for [`JobLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::scheduler::{JobLedger, JobState};

#[test]
fn loom_job_ledger_single_winner_claim() {
    loom::model(|| {
        let ledger = Arc::new(JobLedger::<1>::new());
        let l1 = Arc::clone(&ledger);
        let l2 = Arc::clone(&ledger);

        let t1 = thread::spawn(move || l1.try_claim(0));
        let t2 = thread::spawn(move || l2.try_claim(0));

        let w1 = t1.join().expect("thread 1");
        let w2 = t2.join().expect("thread 2");

        assert_ne!(w1, w2, "strictly one worker may claim slot 0");
        assert_eq!(ledger.state(0), Some(JobState::Running));
        assert!(!ledger.try_claim(0), "claimed slot cannot be re-claimed");

        assert!(ledger.mark_done(0));
        assert!(!ledger.mark_failed(0), "terminal Done must be absorbing");
        assert!(!ledger.mark_done(0), "terminal Done cannot re-transition");
        assert_eq!(ledger.state(0), Some(JobState::Done));
    });
}

#[test]
fn loom_job_ledger_disjoint_slots_no_lost_updates() {
    loom::model(|| {
        let ledger = Arc::new(JobLedger::<2>::new());
        let l1 = Arc::clone(&ledger);
        let l2 = Arc::clone(&ledger);

        let t1 = thread::spawn(move || {
            assert!(l1.try_claim(0));
            assert!(l1.mark_done(0));
        });
        let t2 = thread::spawn(move || {
            assert!(l2.try_claim(1));
            assert!(l2.mark_failed(1));
        });

        t1.join().expect("thread 1");
        t2.join().expect("thread 2");

        let s = ledger.summary();
        assert_eq!(s.pending, 0);
        assert_eq!(s.running, 0);
        assert_eq!(s.done, 1);
        assert_eq!(s.failed, 1);
        assert_eq!(s.total(), 2);
    });
}
