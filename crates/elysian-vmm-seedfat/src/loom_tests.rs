//! Loom DPOR concurrency proofs for [`AtomicSeedSeal`].

use loom::sync::Arc;
use loom::thread;

use crate::seal::{AtomicSeedSeal, SeedSealState};

#[test]
fn loom_seal_succeeds_exactly_once() {
    loom::model(|| {
        let seal = Arc::new(AtomicSeedSeal::new());
        let s1 = Arc::clone(&seal);
        let s2 = Arc::clone(&seal);
        let t1 = thread::spawn(move || s1.seal().is_ok());
        let t2 = thread::spawn(move || s2.seal().is_ok());
        let r1 = t1.join().expect("t1");
        let r2 = t2.join().expect("t2");
        assert_eq!((r1 as u8) + (r2 as u8), 1);
        assert_eq!(seal.state(), SeedSealState::Sealed);
    });
}

#[test]
fn loom_retire_blocks_reads_absorbingly() {
    loom::model(|| {
        let seal = Arc::new(AtomicSeedSeal::sealed());
        let s1 = Arc::clone(&seal);
        let s2 = Arc::clone(&seal);
        let t1 = thread::spawn(move || s1.retire());
        let t2 = thread::spawn(move || s2.check_readable().is_ok());
        t1.join().expect("t1");
        let _ = t2.join().expect("t2");
        assert_eq!(seal.state(), SeedSealState::Retired);
        assert!(seal.check_readable().is_err());
        assert!(seal.seal().is_err());
    });
}
