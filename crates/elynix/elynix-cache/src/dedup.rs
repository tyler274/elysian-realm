//! Atomic upload deduplication table verified under Loom.

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicU8, Ordering};

const EMPTY: u8 = 0;
const UPLOADING: u8 = 1;
const PUBLISHED: u8 = 2;

/// Fixed-size atomic deduplication table ensuring concurrent uploads coalesce cleanly.
pub struct DedupTable<const N: usize> {
    slots: [AtomicU8; N],
}

impl<const N: usize> Default for DedupTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DedupTable<N> {
    /// Creates an empty dedup table with all `N` slots unpublished.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU8::new(EMPTY) }; N],
        }
    }

    /// Creates an empty dedup table under Loom.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU8::new(EMPTY)),
        }
    }

    /// Attempts to claim upload ownership for `slot`.
    ///
    /// Returns `true` for the single writer permitted to publish `slot`.
    pub fn begin_upload(&self, slot: usize) -> bool {
        let Some(cell) = self.slots.get(slot) else {
            return false;
        };
        cell.compare_exchange(EMPTY, UPLOADING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Publishes an `UPLOADING` slot, making it visible to readers.
    pub fn publish(&self, slot: usize) -> bool {
        let Some(cell) = self.slots.get(slot) else {
            return false;
        };
        cell.compare_exchange(UPLOADING, PUBLISHED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Returns `true` iff `slot` is durably published.
    pub fn is_published(&self, slot: usize) -> bool {
        self.slots
            .get(slot)
            .is_some_and(|c| c.load(Ordering::Acquire) == PUBLISHED)
    }
}
