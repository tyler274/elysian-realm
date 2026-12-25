//! Lock-free monotonic publication sequence registry supporting concurrent
//! chapter/artifact builds, verified under Loom DPOR (`cfg(loom)`).

#[cfg(loom)]
use loom::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Coordinates unique monotonic artifact IDs and bounded concurrent slot
/// claims for parallel book/audiobook compilation workers.
pub struct PublicationRegistry {
    next_seq: AtomicUsize,
    active_slots: AtomicUsize,
    max_slots: usize,
}

impl PublicationRegistry {
    /// Creates a new registry allowing at most `max_slots` simultaneous jobs.
    #[must_use]
    pub fn new(max_slots: usize) -> Self {
        Self {
            next_seq: AtomicUsize::new(1),
            active_slots: AtomicUsize::new(0),
            max_slots,
        }
    }

    /// Allocates a strictly unique monotonic artifact sequence ID (`>= 1`).
    #[must_use]
    pub fn next_artifact_id(&self) -> usize {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Attempts to claim one bounded worker slot; returns `true` if claimed.
    #[must_use]
    pub fn try_acquire_slot(&self) -> bool {
        let mut cur = self.active_slots.load(Ordering::Acquire);
        loop {
            if cur >= self.max_slots {
                return false;
            }
            match self.active_slots.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Releases a previously claimed worker slot.
    pub fn release_slot(&self) {
        let prev = self.active_slots.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "release_slot called with zero active slots");
    }

    /// Returns the number of currently claimed worker slots.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_slots.load(Ordering::Acquire)
    }
}
