//! Lock-free render-batch outcome ledger (`#[cfg(all(test, loom))]`-aware).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Tracks unique monotonic track IDs and pass/retry/failure counters across
/// concurrent audiobook rendering workers.
pub struct RenderBatchLedger {
    next_track_id: AtomicUsize,
    passed: AtomicUsize,
    retried: AtomicUsize,
    failed: AtomicUsize,
}

impl RenderBatchLedger {
    /// Creates an empty ledger starting at track ID `1`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_track_id: AtomicUsize::new(1),
            passed: AtomicUsize::new(0),
            retried: AtomicUsize::new(0),
            failed: AtomicUsize::new(0),
        }
    }

    /// Allocates a strictly unique monotonic track ID (`>= 1`).
    #[must_use]
    pub fn next_track_id(&self) -> usize {
        self.next_track_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Records a chapter render outcome atomically.
    pub fn record(&self, passed: bool, retries: usize) {
        if retries > 0 {
            self.retried.fetch_add(retries, Ordering::Release);
        }
        if passed {
            self.passed.fetch_add(1, Ordering::Release);
        } else {
            self.failed.fetch_add(1, Ordering::Release);
        }
    }

    /// Returns `(passed, retried, failed)`.
    #[must_use]
    pub fn totals(&self) -> (usize, usize, usize) {
        (
            self.passed.load(Ordering::Acquire),
            self.retried.load(Ordering::Acquire),
            self.failed.load(Ordering::Acquire),
        )
    }
}

impl Default for RenderBatchLedger {
    fn default() -> Self {
        Self::new()
    }
}
