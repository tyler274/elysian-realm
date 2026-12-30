//! Lock-free, `#![no_std]` write-once digest corpus promoter with Loom DPOR tests.

use crate::sync::{AtomicU64, AtomicUsize, Ordering};

/// Outcome of attempting to promote a crash digest into [`CorpusPromoter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromoteOutcome {
    /// Digest was newly inserted at `slot`.
    Promoted {
        /// Slot index assigned (`0..N`).
        slot: usize,
        /// Non-zero normalized digest stored.
        digest: u64,
    },
    /// Digest was already present at `slot` (no duplicate inserted).
    Duplicate {
        /// Slot index holding the existing entry.
        slot: usize,
        /// Non-zero normalized digest matched.
        digest: u64,
    },
    /// All `N` slots are occupied by other digests.
    Full,
}

/// Fixed-capacity write-once lock-free deduplicating corpus promoter.
///
/// Each slot transitions strictly once from `0` (empty) to a non-zero digest
/// via `compare_exchange`, so two concurrent promoters can never both receive
/// [`PromoteOutcome::Promoted`] for the same digest.
pub struct CorpusPromoter<const N: usize> {
    slots: [AtomicU64; N],
    promoted_count: AtomicUsize,
}

impl<const N: usize> Default for CorpusPromoter<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CorpusPromoter<N> {
    /// Construct an empty promoter (`N >= 1`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicU64::new(0)),
            promoted_count: AtomicUsize::new(0),
        }
    }

    /// Fixed maximum number of unique crash digests retained.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Snapshot of uniquely promoted digests (`0..=N`).
    #[must_use]
    pub fn promoted_count(&self) -> usize {
        self.promoted_count.load(Ordering::Acquire)
    }

    /// Attempt to promote `digest`, clamping `0 -> 1` so `0` remains empty-only.
    pub fn try_promote(&self, digest: u64) -> PromoteOutcome {
        let key = if digest == 0 { 1 } else { digest };
        for (slot, cell) in self.slots.iter().enumerate() {
            let cur = cell.load(Ordering::Acquire);
            if cur == key {
                return PromoteOutcome::Duplicate { slot, digest: key };
            }
            if cur == 0 {
                match cell.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => {
                        self.promoted_count.fetch_add(1, Ordering::Release);
                        return PromoteOutcome::Promoted { slot, digest: key };
                    }
                    Err(actual) => {
                        if actual == key {
                            return PromoteOutcome::Duplicate { slot, digest: key };
                        }
                    }
                }
            }
        }
        PromoteOutcome::Full
    }

    /// Check whether `digest` is already promoted.
    #[must_use]
    pub fn contains(&self, digest: u64) -> bool {
        let key = if digest == 0 { 1 } else { digest };
        self.slots
            .iter()
            .any(|cell| cell.load(Ordering::Acquire) == key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promoter_deduplicates_clamps_zero_and_caps_at_capacity() {
        let p = CorpusPromoter::<2>::new();
        assert_eq!(p.capacity(), 2);
        assert_eq!(p.promoted_count(), 0);
        assert_eq!(
            p.try_promote(0),
            PromoteOutcome::Promoted { slot: 0, digest: 1 }
        );
        assert_eq!(
            p.try_promote(1),
            PromoteOutcome::Duplicate { slot: 0, digest: 1 }
        );
        assert_eq!(
            p.try_promote(42),
            PromoteOutcome::Promoted {
                slot: 1,
                digest: 42
            }
        );
        assert_eq!(p.try_promote(99), PromoteOutcome::Full);
        assert_eq!(p.promoted_count(), 2);
        assert!(p.contains(0));
        assert!(p.contains(42));
        assert!(!p.contains(99));
    }
}

#[cfg(loom)]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_concurrent_same_digest_promotes_exactly_once() {
        loom::model(|| {
            let promoter = Arc::new(CorpusPromoter::<4>::new());
            let p1 = Arc::clone(&promoter);
            let p2 = Arc::clone(&promoter);
            let t1 = thread::spawn(move || p1.try_promote(0xDEAD_BEEF));
            let t2 = thread::spawn(move || p2.try_promote(0xDEAD_BEEF));
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            let promoted = usize::from(matches!(r1, PromoteOutcome::Promoted { .. }))
                + usize::from(matches!(r2, PromoteOutcome::Promoted { .. }));
            let dup = usize::from(matches!(r1, PromoteOutcome::Duplicate { .. }))
                + usize::from(matches!(r2, PromoteOutcome::Duplicate { .. }));
            assert_eq!(promoted, 1);
            assert_eq!(dup, 1);
            assert_eq!(promoter.promoted_count(), 1);
        });
    }

    #[test]
    fn loom_concurrent_distinct_digests_both_promote() {
        loom::model(|| {
            let promoter = Arc::new(CorpusPromoter::<2>::new());
            let p1 = Arc::clone(&promoter);
            let p2 = Arc::clone(&promoter);
            let t1 = thread::spawn(move || p1.try_promote(11));
            let t2 = thread::spawn(move || p2.try_promote(22));
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            match (r1, r2) {
                (
                    PromoteOutcome::Promoted { slot: s1, .. },
                    PromoteOutcome::Promoted { slot: s2, .. },
                ) => assert_ne!(s1, s2),
                _ => panic!("both distinct digests must promote"),
            }
            assert_eq!(promoter.promoted_count(), 2);
        });
    }

    #[test]
    fn loom_concurrent_capacity_never_overflows() {
        loom::model(|| {
            let promoter = Arc::new(CorpusPromoter::<1>::new());
            let p1 = Arc::clone(&promoter);
            let p2 = Arc::clone(&promoter);
            let t1 = thread::spawn(move || p1.try_promote(101));
            let t2 = thread::spawn(move || p2.try_promote(202));
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            let promoted = usize::from(matches!(r1, PromoteOutcome::Promoted { .. }))
                + usize::from(matches!(r2, PromoteOutcome::Promoted { .. }));
            let full = usize::from(matches!(r1, PromoteOutcome::Full))
                + usize::from(matches!(r2, PromoteOutcome::Full));
            assert_eq!(promoted, 1);
            assert_eq!(full, 1);
            assert_eq!(promoter.promoted_count(), 1);
        });
    }
}
