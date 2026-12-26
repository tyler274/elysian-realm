//! Loom DPOR concurrency tests for [`crate::session::AtomicDogfoodSession`].

use loom::sync::Arc;
use loom::thread;

use crate::session::{AtomicDogfoodSession, DogfoodPhase};

#[test]
fn loom_session_single_winner_transition() {
    loom::model(|| {
        let session = Arc::new(AtomicDogfoodSession::new());
        let s1 = Arc::clone(&session);
        let t1 =
            thread::spawn(move || s1.transition(DogfoodPhase::Idle, DogfoodPhase::Provisioned));
        let s2 = Arc::clone(&session);
        let t2 =
            thread::spawn(move || s2.transition(DogfoodPhase::Idle, DogfoodPhase::Provisioned));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let winners = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(winners, 1);
        assert_eq!(session.snapshot(), (DogfoodPhase::Provisioned, 1));
    });
}

#[test]
fn loom_session_teardown_absorbs_concurrent_advance() {
    loom::model(|| {
        let session = Arc::new(AtomicDogfoodSession::new());
        assert_eq!(
            session.transition(DogfoodPhase::Idle, DogfoodPhase::Provisioned),
            Ok(1)
        );
        let s1 = Arc::clone(&session);
        let t1 =
            thread::spawn(move || s1.transition(DogfoodPhase::Provisioned, DogfoodPhase::Ready));
        let s2 = Arc::clone(&session);
        let t2 = thread::spawn(move || s2.teardown());

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let (phase, epoch) = session.snapshot();
        assert!(epoch >= 2 && epoch <= 3);
        if r2.is_ok() {
            assert_eq!(phase, DogfoodPhase::TornDown);
        } else {
            assert!(r1.is_ok());
            assert_eq!(phase, DogfoodPhase::Ready);
        }
    });
}
