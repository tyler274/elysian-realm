//! Lock-free single-word absorbing degraded-soak health latch.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU8, Ordering};

/// Monotonic health state observed during a degraded-mode soak campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SoakHealth {
    /// All invariants held with no degraded fallback active.
    Healthy = 0,
    /// Recoverable degraded condition observed (e.g. retried link flap or bounded OOM shedding).
    Degraded = 1,
    /// Fatal invariant breach or exhausted recovery budget (absorbing).
    Faulted = 2,
}

impl SoakHealth {
    /// Decodes a raw byte tag into a [`SoakHealth`] value (fail-closed to `Faulted`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Healthy,
            1 => Self::Degraded,
            _ => Self::Faulted,
        }
    }

    /// Numeric severity rank (`Healthy(0) < Degraded(1) < Faulted(2)`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }
}

/// Lock-free single-word latch enforcing monotonic severity escalation.
pub struct AtomicSoakLatch {
    state: AtomicU8,
}

impl AtomicSoakLatch {
    /// Creates a new latch initialized to [`SoakHealth::Healthy`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(SoakHealth::Healthy as u8),
        }
    }

    /// Creates a new latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(SoakHealth::Healthy as u8),
        }
    }

    /// Reads the current health state.
    pub fn load(&self) -> SoakHealth {
        SoakHealth::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Advances the latch to `next` iff `next.rank()` exceeds the current state.
    pub fn escalate(&self, next: SoakHealth) -> SoakHealth {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let cur_h = SoakHealth::from_u8(cur);
            if next.rank() <= cur_h.rank() {
                return cur_h;
            }
            match self.state.compare_exchange_weak(
                cur,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(obs) => cur = obs,
            }
        }
    }
}

impl Default for AtomicSoakLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn soak_latch_escalates_monotonically() {
        let latch = AtomicSoakLatch::new();
        assert_eq!(latch.load(), SoakHealth::Healthy);
        assert_eq!(latch.escalate(SoakHealth::Degraded), SoakHealth::Degraded);
        assert_eq!(latch.escalate(SoakHealth::Healthy), SoakHealth::Degraded);
        assert_eq!(latch.escalate(SoakHealth::Faulted), SoakHealth::Faulted);
        assert_eq!(latch.escalate(SoakHealth::Degraded), SoakHealth::Faulted);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_faulted_dominates_degraded() {
        loom::model(|| {
            let latch = Arc::new(AtomicSoakLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                l1.escalate(SoakHealth::Degraded);
            });
            let t2 = thread::spawn(move || {
                l2.escalate(SoakHealth::Faulted);
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(latch.load(), SoakHealth::Faulted);
        });
    }

    #[test]
    fn loom_degraded_never_reverts() {
        loom::model(|| {
            let latch = Arc::new(AtomicSoakLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                l1.escalate(SoakHealth::Degraded);
            });
            let t2 = thread::spawn(move || {
                let first = l2.load();
                let second = l2.load();
                assert!(second.rank() >= first.rank());
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(latch.load(), SoakHealth::Degraded);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_soak_latch_severity_order() {
        let a = SoakHealth::from_u8(kani::any());
        let b = SoakHealth::from_u8(kani::any());
        if a == SoakHealth::Faulted {
            assert!(a.rank() >= b.rank());
        }
        if b == SoakHealth::Healthy {
            assert!(a.rank() >= b.rank());
        }
    }
}
