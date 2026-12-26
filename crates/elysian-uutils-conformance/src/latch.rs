//! Lock-free absorbing fallback latch for `uutils` compatibility gating.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Monotonic absorbing latch that records whether a GNU fallback or parity
/// violation was triggered during evaluation.
///
/// Once tripped (`true`), the latch never reverts to `false`.
pub struct AtomicFallbackLatch {
    tripped: AtomicBool,
    fallback_events: AtomicUsize,
}

impl AtomicFallbackLatch {
    /// Creates a new un-tripped fallback latch.
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            tripped: AtomicBool::new(false),
            fallback_events: AtomicUsize::new(0),
        }
    }

    /// Creates a new un-tripped fallback latch under Loom.
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            tripped: AtomicBool::new(false),
            fallback_events: AtomicUsize::new(0),
        }
    }

    /// Trips the latch and increments the fallback event counter monotonically.
    pub fn trip(&self) {
        self.tripped.store(true, Ordering::Release);
        self.fallback_events.fetch_add(1, Ordering::AcqRel);
    }

    /// Returns `true` if the latch has ever been tripped.
    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }

    /// Returns the total number of recorded fallback trigger events.
    pub fn event_count(&self) -> usize {
        self.fallback_events.load(Ordering::Acquire)
    }
}

impl Default for AtomicFallbackLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn latch_is_absorbing_and_monotonic() {
        let latch = AtomicFallbackLatch::new();
        assert!(!latch.is_tripped());
        assert_eq!(latch.event_count(), 0);
        latch.trip();
        assert!(latch.is_tripped());
        assert_eq!(latch.event_count(), 1);
        latch.trip();
        assert!(latch.is_tripped());
        assert_eq!(latch.event_count(), 2);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_fallback_latch_absorbing() {
        loom::model(|| {
            let latch = Arc::new(AtomicFallbackLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                l1.trip();
                assert!(l1.is_tripped());
            });
            let t2 = thread::spawn(move || {
                let first = l2.is_tripped();
                let second = l2.is_tripped();
                if first {
                    assert!(second);
                }
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(latch.is_tripped());
            assert_eq!(latch.event_count(), 1);
        });
    }

    #[test]
    fn loom_fallback_latch_count_monotonic() {
        loom::model(|| {
            let latch = Arc::new(AtomicFallbackLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                l1.trip();
            });
            let t2 = thread::spawn(move || {
                l2.trip();
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(latch.is_tripped());
            assert_eq!(latch.event_count(), 2);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fallback_latch_absorbing() {
        let latch = AtomicFallbackLatch::new();
        assert!(!latch.is_tripped());
        let trigger: bool = kani::any();
        if trigger {
            latch.trip();
            assert!(latch.is_tripped());
            assert!(latch.event_count() == 1);
        } else {
            assert!(!latch.is_tripped());
            assert!(latch.event_count() == 0);
        }
    }
}
