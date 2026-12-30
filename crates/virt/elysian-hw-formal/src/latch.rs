//! Lock-free single-word absorbing verification outcome latch.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU8, Ordering};

/// Monotonic outcome recorded by [`AtomicVerificationLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VerificationOutcome {
    /// Verification has not completed yet.
    Pending = 0,
    /// Property or equivalence was formally proved and independently checked.
    Proved = 1,
    /// Counterexample or non-equivalence witness was found and simulated.
    Refuted = 2,
    /// Verification hit a resource cap (fail-closed unknown).
    ResourceLimit = 3,
}

impl VerificationOutcome {
    /// Decodes a raw byte tag into a [`VerificationOutcome`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Pending,
            1 => Self::Proved,
            2 => Self::Refuted,
            _ => Self::ResourceLimit,
        }
    }

    /// Returns priority rank ensuring fail-closed dominance:
    /// `Pending (0) < Proved (1) < ResourceLimit (2) < Refuted (3)`.
    pub const fn dominance_rank(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Proved => 1,
            Self::ResourceLimit => 2,
            Self::Refuted => 3,
        }
    }
}

/// Lock-free single-word latch where transitions only move upward in
/// [`VerificationOutcome::dominance_rank`]. Once `Refuted`, it stays `Refuted`.
pub struct AtomicVerificationLatch {
    state: AtomicU8,
}

impl AtomicVerificationLatch {
    /// Creates a new latch initialized to [`VerificationOutcome::Pending`].
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(VerificationOutcome::Pending as u8),
        }
    }

    /// Creates a new latch under Loom.
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(VerificationOutcome::Pending as u8),
        }
    }

    /// Reads the current verification outcome.
    pub fn load(&self) -> VerificationOutcome {
        VerificationOutcome::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Records `next` iff its dominance rank strictly exceeds the current state.
    pub fn record(&self, next: VerificationOutcome) -> VerificationOutcome {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let cur_out = VerificationOutcome::from_u8(cur);
            if next.dominance_rank() <= cur_out.dominance_rank() {
                return cur_out;
            }
            match self.state.compare_exchange_weak(
                cur,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(observed) => cur = observed,
            }
        }
    }
}

impl Default for AtomicVerificationLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn latch_enforces_refuted_dominance() {
        let l = AtomicVerificationLatch::new();
        assert_eq!(l.load(), VerificationOutcome::Pending);
        assert_eq!(
            l.record(VerificationOutcome::Proved),
            VerificationOutcome::Proved
        );
        assert_eq!(
            l.record(VerificationOutcome::ResourceLimit),
            VerificationOutcome::ResourceLimit
        );
        assert_eq!(
            l.record(VerificationOutcome::Proved),
            VerificationOutcome::ResourceLimit
        );
        assert_eq!(
            l.record(VerificationOutcome::Refuted),
            VerificationOutcome::Refuted
        );
        assert_eq!(
            l.record(VerificationOutcome::Proved),
            VerificationOutcome::Refuted
        );
        assert_eq!(
            l.record(VerificationOutcome::ResourceLimit),
            VerificationOutcome::Refuted
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_refuted_dominates_proved() {
        loom::model(|| {
            let latch = Arc::new(AtomicVerificationLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                l1.record(VerificationOutcome::Proved);
            });
            let t2 = thread::spawn(move || {
                l2.record(VerificationOutcome::Refuted);
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(latch.load(), VerificationOutcome::Refuted);
        });
    }

    #[test]
    fn loom_limit_dominates_proved() {
        loom::model(|| {
            let latch = Arc::new(AtomicVerificationLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                l1.record(VerificationOutcome::Proved);
            });
            let t2 = thread::spawn(move || {
                l2.record(VerificationOutcome::ResourceLimit);
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(latch.load(), VerificationOutcome::ResourceLimit);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_dominance_rank_total_order() {
        let a_raw: u8 = kani::any();
        let b_raw: u8 = kani::any();
        let a = VerificationOutcome::from_u8(a_raw);
        let b = VerificationOutcome::from_u8(b_raw);
        if a == VerificationOutcome::Refuted {
            assert!(a.dominance_rank() >= b.dominance_rank());
        }
        if b == VerificationOutcome::Pending {
            assert!(a.dominance_rank() >= b.dominance_rank());
        }
    }
}
