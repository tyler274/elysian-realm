//! Single-word lock-free simulation cancellation and progress latch.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Result, SimError};

/// High-bit absorbing cancellation flag packed into the progress word.
pub const CANCEL_BIT: u64 = 1u64 << 63;
/// Maximum representable simulation progress tick (`CANCEL_BIT - 1`).
pub const MAX_PROGRESS_TICKS: u64 = CANCEL_BIT - 1;

/// Single-word atomic simulation progress counter with absorbing cancellation.
///
/// The top bit ([`CANCEL_BIT`]) latches irreversibly once [`Self::cancel`] is
/// called; the lower 63 bits track monotonic progress ticks.
pub struct SimCancelLatch {
    word: AtomicU64,
}

impl SimCancelLatch {
    /// Creates a new uncancelled latch at progress tick `0`.
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Latches cancellation permanently and returns whether this call won the transition.
    pub fn cancel(&self) -> bool {
        let prev = self.word.fetch_or(CANCEL_BIT, Ordering::AcqRel);
        (prev & CANCEL_BIT) == 0
    }

    /// Returns `true` if cancellation has been latched.
    pub fn is_cancelled(&self) -> bool {
        (self.word.load(Ordering::Acquire) & CANCEL_BIT) != 0
    }

    /// Advances the progress counter by `1` unless cancelled or saturated.
    ///
    /// Returns `Ok(new_tick)` or `Err(SimError::Cancelled)` if cancelled.
    pub fn record_tick(&self) -> Result<u64> {
        loop {
            let cur = self.word.load(Ordering::Acquire);
            if (cur & CANCEL_BIT) != 0 {
                return Err(SimError::Cancelled);
            }
            let next = (cur & MAX_PROGRESS_TICKS)
                .saturating_add(1)
                .min(MAX_PROGRESS_TICKS);
            if self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(next);
            }
        }
    }

    /// Reads the current progress tick count (excluding [`CANCEL_BIT`]).
    pub fn progress_ticks(&self) -> u64 {
        self.word.load(Ordering::Acquire) & MAX_PROGRESS_TICKS
    }
}

impl Default for SimCancelLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn cancel_is_absorbing_and_blocks_ticks() {
        let latch = SimCancelLatch::new();
        assert!(!latch.is_cancelled());
        assert_eq!(latch.record_tick(), Ok(1));
        assert_eq!(latch.record_tick(), Ok(2));
        assert_eq!(latch.progress_ticks(), 2);
        assert!(latch.cancel());
        assert!(!latch.cancel());
        assert!(latch.is_cancelled());
        assert_eq!(latch.record_tick(), Err(SimError::Cancelled));
        assert_eq!(latch.progress_ticks(), 2);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_cancel_is_absorbing_under_concurrent_ticks() {
        loom::model(|| {
            let latch = Arc::new(SimCancelLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let worker = thread::spawn(move || {
                let _ = l1.record_tick();
            });
            let canceller = thread::spawn(move || l2.cancel());
            worker.join().expect("worker joined");
            let won = canceller.join().expect("canceller joined");
            assert!(won);
            assert!(latch.is_cancelled());
            assert_eq!(latch.record_tick(), Err(SimError::Cancelled));
            assert!(latch.progress_ticks() <= 1);
        });
    }

    #[test]
    fn loom_two_cancellers_exactly_one_wins() {
        loom::model(|| {
            let latch = Arc::new(SimCancelLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.cancel());
            let t2 = thread::spawn(move || l2.cancel());
            let w1 = t1.join().expect("t1 joined");
            let w2 = t2.join().expect("t2 joined");
            assert_ne!(w1, w2);
            assert!(latch.is_cancelled());
        });
    }
}
