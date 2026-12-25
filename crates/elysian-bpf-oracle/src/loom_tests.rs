//! Exhaustive Loom DPOR concurrency models for [`AtomicSoundnessLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::ledger::{AtomicSoundnessLedger, VerdictComparison, VerifierVerdict};

#[test]
fn loom_concurrent_matches_lose_no_updates() {
    loom::model(|| {
        let ledger = Arc::new(AtomicSoundnessLedger::new());
        let l1 = Arc::clone(&ledger);
        let l2 = Arc::clone(&ledger);

        let t1 = thread::spawn(move || l1.record(VerifierVerdict::Accept, VerifierVerdict::Accept));
        let t2 = thread::spawn(move || l2.record(VerifierVerdict::Reject, VerifierVerdict::Reject));

        assert_eq!(t1.join().unwrap(), VerdictComparison::SoundMatch);
        assert_eq!(t2.join().unwrap(), VerdictComparison::SoundMatch);
        let snap = ledger.snapshot();
        assert_eq!(snap.matches, 2);
        assert!(snap.is_release_sound());
    });
}

#[test]
fn loom_unsound_false_accept_dominates_and_absorbs() {
    loom::model(|| {
        let ledger = Arc::new(AtomicSoundnessLedger::new());
        let l1 = Arc::clone(&ledger);
        let l2 = Arc::clone(&ledger);

        let t1 = thread::spawn(move || l1.record(VerifierVerdict::Reject, VerifierVerdict::Accept));
        let t2 = thread::spawn(move || l2.record(VerifierVerdict::Accept, VerifierVerdict::Accept));

        assert_eq!(t1.join().unwrap(), VerdictComparison::UnsoundFalseAccept);
        assert_eq!(t2.join().unwrap(), VerdictComparison::SoundMatch);
        let snap = ledger.snapshot();
        assert!(snap.unsound_accept_seen);
        assert_eq!(snap.matches, 1);
        assert!(!snap.is_release_sound());
    });
}

#[test]
fn loom_mixed_false_reject_and_match_preserve_exact_lanes() {
    loom::model(|| {
        let ledger = Arc::new(AtomicSoundnessLedger::new());
        let l1 = Arc::clone(&ledger);
        let l2 = Arc::clone(&ledger);

        let t1 = thread::spawn(move || l1.record(VerifierVerdict::Accept, VerifierVerdict::Reject));
        let t2 = thread::spawn(move || l2.record(VerifierVerdict::Accept, VerifierVerdict::Accept));

        assert_eq!(t1.join().unwrap(), VerdictComparison::FalseReject);
        assert_eq!(t2.join().unwrap(), VerdictComparison::SoundMatch);
        let snap = ledger.snapshot();
        assert_eq!(snap.matches, 1);
        assert_eq!(snap.false_rejects, 1);
        assert!(!snap.unsound_accept_seen);
        assert!(!snap.is_release_sound());
    });
}
