//! Lock-free absorbing revision and cache-hit epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once an unrecoverable frontend/LSP fault is latched.
pub const DEP_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit document revision epoch stored in bits `32..=62`.
pub const DEP_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit revision epoch after shifting right by [`DEP_EPOCH_SHIFT`].
pub const DEP_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit incremental cache-hit counter stored in bits `0..=31`.
pub const DEP_HITS_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(revision, cache_hits, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_dep_epoch(revision: u32, cache_hits: u32, faulted: bool) -> u64 {
    let fault = if faulted { DEP_FAULT_BIT } else { 0 };
    let rev = ((revision & DEP_EPOCH_MASK) as u64) << DEP_EPOCH_SHIFT;
    fault | rev | (cache_hits as u64)
}

/// Unpacks a 64-bit epoch word into `(revision, cache_hits, faulted)`.
#[must_use]
pub const fn unpack_dep_epoch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & DEP_FAULT_BIT) != 0;
    let revision = ((raw >> DEP_EPOCH_SHIFT) as u32) & DEP_EPOCH_MASK;
    let cache_hits = (raw as u32) & DEP_HITS_MASK;
    (revision, cache_hits, faulted)
}

/// Single-word lock-free epoch tracker for incremental query invalidation.
pub struct AtomicDepEpoch {
    state: AtomicU64,
}

impl AtomicDepEpoch {
    /// Creates a new epoch tracker in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(revision: u32, cache_hits: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_dep_epoch(revision, cache_hits, false)),
        }
    }

    /// Creates a new epoch tracker in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(revision: u32, cache_hits: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_dep_epoch(revision, cache_hits, false)),
        }
    }

    /// Saturating-increments the revision counter while preserving hits and fault bit.
    pub fn advance_revision(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (rev, hits, faulted) = unpack_dep_epoch(cur);
            let next_rev = rev.saturating_add(1) & DEP_EPOCH_MASK;
            let next = pack_dep_epoch(next_rev, hits, faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_dep_epoch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Saturating-increments the incremental query cache-hit counter.
    pub fn record_cache_hit(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (rev, hits, faulted) = unpack_dep_epoch(cur);
            let next = pack_dep_epoch(rev, hits.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_dep_epoch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(DEP_FAULT_BIT, Ordering::AcqRel);
        unpack_dep_epoch(prev | DEP_FAULT_BIT)
    }

    /// Returns the current `(revision, cache_hits, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_dep_epoch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & DEP_FAULT_BIT) != 0
    }
}

impl Default for AtomicDepEpoch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
