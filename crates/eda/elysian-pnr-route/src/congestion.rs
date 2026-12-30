// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lock-free packed congestion cell and absorbing router latch (`DAB-1442`).
//!
//! Switches cleanly between `core::sync::atomic` and `loom::sync::atomic` via
//! `sync_prim` so every state transition is exhaustively checked under
//! Loom DPOR and runs `#![no_std]` with zero unsafe code.

use crate::graph::RouteError;
use crate::sync_prim::{AtomicU64, Ordering};

/// High-bit flag marking an absorbing fatal fault in [`AtomicRouterLatch`].
pub const ROUTER_LATCH_FAULT_BIT: u64 = 1u64 << 63;

/// Second-highest bit flag marking single-winner completion in [`AtomicRouterLatch`].
pub const ROUTER_LATCH_COMPLETE_BIT: u64 = 1u64 << 62;

/// Mask covering the 62-bit iteration counter in [`AtomicRouterLatch`].
pub const ROUTER_LATCH_ITER_MASK: u64 = (1u64 << 62) - 1;

/// Pack `(history_q8, occupancy)` into one 64-bit atomic word.
#[inline]
#[must_use]
pub const fn pack_congestion_word(history_q8: u32, occupancy: u32) -> u64 {
    ((history_q8 as u64) << 32) | (occupancy as u64)
}

/// Unpack a 64-bit congestion word into `(history_q8, occupancy)`.
#[inline]
#[must_use]
pub const fn unpack_congestion_word(word: u64) -> (u32, u32) {
    ((word >> 32) as u32, word as u32)
}

/// Point-in-time snapshot of an [`AtomicCongestionCell`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionSnapshot {
    /// Accumulated PathFinder historical congestion penalty in Q8 fixed-point.
    pub history_q8: u32,
    /// Current number of nets occupying this routing resource.
    pub occupancy: u32,
}

/// Single-word lock-free congestion cell packing `history_q8` (high 32 bits)
/// and `occupancy` (low 32 bits).
#[derive(Debug)]
pub struct AtomicCongestionCell {
    word: AtomicU64,
}

impl AtomicCongestionCell {
    /// Create a congestion cell with initial `history_q8` and `occupancy`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(history_q8: u32, occupancy: u32) -> Self {
        Self {
            word: AtomicU64::new(pack_congestion_word(history_q8, occupancy)),
        }
    }

    /// Create a congestion cell with initial `history_q8` and `occupancy` (Loom build).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(history_q8: u32, occupancy: u32) -> Self {
        Self {
            word: AtomicU64::new(pack_congestion_word(history_q8, occupancy)),
        }
    }

    /// Load a consistent `(history_q8, occupancy)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> CongestionSnapshot {
        let (history_q8, occupancy) = unpack_congestion_word(self.word.load(Ordering::Acquire));
        CongestionSnapshot {
            history_q8,
            occupancy,
        }
    }

    /// Atomically increment occupancy if it is strictly below `max_occupancy` and `u32::MAX`.
    pub fn try_increment_occupancy(&self, max_occupancy: u32) -> Result<u32, RouteError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (history_q8, occupancy) = unpack_congestion_word(cur);
            if occupancy >= max_occupancy || occupancy == u32::MAX {
                return Err(RouteError::Overflow);
            }
            let next_occ = occupancy + 1;
            let next = pack_congestion_word(history_q8, next_occ);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_occ),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Atomically decrement occupancy if greater than zero, returning the new occupancy.
    #[must_use]
    pub fn try_decrement_occupancy(&self) -> Option<u32> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (history_q8, occupancy) = unpack_congestion_word(cur);
            if occupancy == 0 {
                return None;
            }
            let next_occ = occupancy - 1;
            let next = pack_congestion_word(history_q8, next_occ);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(next_occ),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Saturatingly add `delta_q8` to `history_q8` without disturbing `occupancy`.
    pub fn bump_history_q8(&self, delta_q8: u32) -> u32 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (history_q8, occupancy) = unpack_congestion_word(cur);
            let next_hist = history_q8.saturating_add(delta_q8);
            let next = pack_congestion_word(next_hist, occupancy);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_hist,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Clear `occupancy` to zero while preserving `history_q8`.
    pub fn reset_occupancy(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (history_q8, _) = unpack_congestion_word(cur);
            let next = pack_congestion_word(history_q8, 0);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Returns `true` when current occupancy strictly exceeds `capacity`.
    #[inline]
    #[must_use]
    pub fn over_capacity(&self, capacity: u16) -> bool {
        self.snapshot().occupancy > capacity as u32
    }
}

/// Pack `(faulted, completed, iteration)` into one 64-bit router latch word.
#[inline]
#[must_use]
pub const fn pack_router_latch(faulted: bool, completed: bool, iteration: u64) -> u64 {
    let mut word = iteration & ROUTER_LATCH_ITER_MASK;
    if faulted {
        word |= ROUTER_LATCH_FAULT_BIT;
    }
    if completed {
        word |= ROUTER_LATCH_COMPLETE_BIT;
    }
    word
}

/// Unpack a 64-bit router latch word into `(faulted, completed, iteration)`.
#[inline]
#[must_use]
pub const fn unpack_router_latch(word: u64) -> (bool, bool, u64) {
    (
        (word & ROUTER_LATCH_FAULT_BIT) != 0,
        (word & ROUTER_LATCH_COMPLETE_BIT) != 0,
        word & ROUTER_LATCH_ITER_MASK,
    )
}

/// Snapshot of an [`AtomicRouterLatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterLatchSnapshot {
    /// Absorbing fault state; once `true`, neither advancement nor completion succeeds.
    pub faulted: bool,
    /// Single-winner completion flag.
    pub completed: bool,
    /// Current negotiation iteration counter (`0..=ROUTER_LATCH_ITER_MASK`).
    pub iteration: u64,
}

/// Lock-free single-word router state latch with absorbing fault semantics and
/// single-winner completion.
#[derive(Debug)]
pub struct AtomicRouterLatch {
    word: AtomicU64,
}

impl AtomicRouterLatch {
    /// Construct a fresh latch at `iteration` (clamped to [`ROUTER_LATCH_ITER_MASK`]).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(iteration: u64) -> Self {
        Self {
            word: AtomicU64::new(pack_router_latch(false, false, iteration)),
        }
    }

    /// Construct a fresh latch at `iteration` (Loom build).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(iteration: u64) -> Self {
        Self {
            word: AtomicU64::new(pack_router_latch(false, false, iteration)),
        }
    }

    /// Read a consistent snapshot of the latch state.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> RouterLatchSnapshot {
        let (faulted, completed, iteration) =
            unpack_router_latch(self.word.load(Ordering::Acquire));
        RouterLatchSnapshot {
            faulted,
            completed,
            iteration,
        }
    }

    /// Advance the iteration counter by one if neither faulted, completed, nor saturated.
    #[must_use]
    pub fn try_advance_iteration(&self) -> Option<u64> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, completed, iteration) = unpack_router_latch(cur);
            if faulted || completed || iteration == ROUTER_LATCH_ITER_MASK {
                return None;
            }
            let next_iter = iteration + 1;
            let next = pack_router_latch(false, false, next_iter);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(next_iter),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Trip the absorbing fault bit, preserving `completed` and `iteration`.
    /// Returns the iteration count at the time of the fault.
    pub fn trip_fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, completed, iteration) = unpack_router_latch(cur);
            let next = pack_router_latch(true, completed, iteration);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return iteration,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Attempt to become the single completion winner. Returns `false` if already
    /// completed or faulted.
    #[must_use]
    pub fn try_mark_complete(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, completed, iteration) = unpack_router_latch(cur);
            if faulted || completed {
                return false;
            }
            let next = pack_router_latch(false, true, iteration);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn congestion_pack_unpack_and_ops() {
        let word = pack_congestion_word(0x1234_5678, 0x9ABC_DEF0);
        assert_eq!(unpack_congestion_word(word), (0x1234_5678, 0x9ABC_DEF0));

        let cell = AtomicCongestionCell::new(10, 0);
        assert_eq!(cell.try_decrement_occupancy(), None);
        assert_eq!(cell.try_increment_occupancy(2), Ok(1));
        assert_eq!(cell.try_increment_occupancy(2), Ok(2));
        assert_eq!(cell.try_increment_occupancy(2), Err(RouteError::Overflow));
        assert!(cell.over_capacity(1));
        assert_eq!(cell.bump_history_q8(256), 266);
        assert_eq!(cell.snapshot().occupancy, 2);
        cell.reset_occupancy();
        assert_eq!(
            cell.snapshot(),
            CongestionSnapshot {
                history_q8: 266,
                occupancy: 0
            }
        );
    }

    #[test]
    fn router_latch_absorbing_fault_and_completion() {
        let latch = AtomicRouterLatch::new(0);
        assert_eq!(latch.try_advance_iteration(), Some(1));
        assert_eq!(latch.trip_fault(), 1);
        assert!(latch.snapshot().faulted);
        assert_eq!(latch.try_advance_iteration(), None);
        assert!(!latch.try_mark_complete());

        let clean = AtomicRouterLatch::new(0);
        assert!(clean.try_mark_complete());
        assert!(!clean.try_mark_complete());
        assert_eq!(clean.try_advance_iteration(), None);
    }
}
