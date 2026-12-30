//! Lock-free audit ledger for concurrent judge-panel evaluations
//! (`cfg(loom)`-aware for exhaustive DPOR verification).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Tracks monotonic cue sequence numbers alongside approved/rejected verdict
/// totals without locks.
pub struct DirectorAuditLedger {
    next_cue_seq: AtomicUsize,
    approved: AtomicUsize,
    rejected: AtomicUsize,
}

impl DirectorAuditLedger {
    /// Creates an empty ledger starting at cue sequence `1`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_cue_seq: AtomicUsize::new(1),
            approved: AtomicUsize::new(0),
            rejected: AtomicUsize::new(0),
        }
    }

    /// Allocates a strictly unique monotonic cue sequence ID (`>= 1`).
    #[must_use]
    pub fn next_cue_id(&self) -> usize {
        self.next_cue_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Records the outcome of a judge-panel decision atomically.
    pub fn record_decision(&self, approved: bool) {
        if approved {
            self.approved.fetch_add(1, Ordering::Release);
        } else {
            self.rejected.fetch_add(1, Ordering::Release);
        }
    }

    /// Returns `(approved_count, rejected_count)`.
    #[must_use]
    pub fn totals(&self) -> (usize, usize) {
        (
            self.approved.load(Ordering::Acquire),
            self.rejected.load(Ordering::Acquire),
        )
    }
}

impl Default for DirectorAuditLedger {
    fn default() -> Self {
        Self::new()
    }
}
