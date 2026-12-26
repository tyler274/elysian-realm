//! Fail-closed upstream CVE ratchet and lock-free ingestion counters.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::UpstreamWatchError;
use crate::classify::Classification;

/// Snapshot metrics tracked by `upstream-cve-ratchet.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CveRatchet {
    /// Advisories without a completed 4-way classification (must stay `0`).
    pub open_unclassified: u64,
    /// Open relevant logic or concurrency advisories (must not increase).
    pub open_logic_or_concurrency: u64,
    /// Verified clean-room regression proofs landed (must not decrease).
    pub verified_regressions: u64,
    /// Cumulative advisories prevented by `#![forbid(unsafe_code)]` Rust (must not decrease).
    pub memory_safety_prevented_total: u64,
}

/// Pure scalar fail-closed ratchet transition check mirrored in Verus and Kani.
#[must_use]
pub const fn is_ratchet_step_valid(
    prev_open_logic: u64,
    next_open_logic: u64,
    prev_verified: u64,
    next_verified: u64,
    prev_prevented: u64,
    next_prevented: u64,
    next_unclassified: u64,
) -> bool {
    next_unclassified == 0
        && next_open_logic <= prev_open_logic
        && next_verified >= prev_verified
        && next_prevented >= prev_prevented
}

/// Evaluates whether `next` satisfies the fail-closed CVE ratchet relative to `prev`.
pub const fn evaluate_ratchet_step(
    prev: &CveRatchet,
    next: &CveRatchet,
) -> Result<(), UpstreamWatchError> {
    if is_ratchet_step_valid(
        prev.open_logic_or_concurrency,
        next.open_logic_or_concurrency,
        prev.verified_regressions,
        next.verified_regressions,
        prev.memory_safety_prevented_total,
        next.memory_safety_prevented_total,
        next.open_unclassified,
    ) {
        Ok(())
    } else {
        Err(UpstreamWatchError::RatchetRegression)
    }
}

/// Snapshot of [`AtomicWatchState`] ingestion counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchSnapshot {
    /// Total ingested advisory count.
    pub ingested_total: u64,
    /// Count classified as `MEMORY_SAFETY_PREVENTED`.
    pub memory_safety_prevented: u64,
    /// Count classified as `LOGIC_OR_CONCURRENCY_RELEVANT`.
    pub logic_or_concurrency: u64,
    /// Count classified as `PERF_OPTIMIZATION_CANDIDATE`.
    pub perf_candidate: u64,
    /// Count classified as `NOT_APPLICABLE`.
    pub not_applicable: u64,
}

/// Lock-free advisory classification counters safe for concurrent ingestion.
///
/// Writers increment the bucket counter with `Release` and then bump
/// `ingested_total` with `AcqRel`, chaining release sequences across threads
/// so a reader observing `ingested_total == k` with `Acquire` observes all `k`
/// preceding bucket increments.
pub struct AtomicWatchState {
    ingested_total: AtomicU64,
    memory_safety_prevented: AtomicU64,
    logic_or_concurrency: AtomicU64,
    perf_candidate: AtomicU64,
    not_applicable: AtomicU64,
}

impl AtomicWatchState {
    /// Creates a zero-initialized counter set.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ingested_total: AtomicU64::new(0),
            memory_safety_prevented: AtomicU64::new(0),
            logic_or_concurrency: AtomicU64::new(0),
            perf_candidate: AtomicU64::new(0),
            not_applicable: AtomicU64::new(0),
        }
    }

    /// Creates a zero-initialized counter set under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            ingested_total: AtomicU64::new(0),
            memory_safety_prevented: AtomicU64::new(0),
            logic_or_concurrency: AtomicU64::new(0),
            perf_candidate: AtomicU64::new(0),
            not_applicable: AtomicU64::new(0),
        }
    }

    /// Records one classified advisory without losing concurrent updates.
    pub fn record(&self, class: Classification) {
        match class {
            Classification::MemorySafetyPrevented => {
                self.memory_safety_prevented.fetch_add(1, Ordering::Release);
            }
            Classification::LogicOrConcurrencyRelevant => {
                self.logic_or_concurrency.fetch_add(1, Ordering::Release);
            }
            Classification::PerfOptimizationCandidate => {
                self.perf_candidate.fetch_add(1, Ordering::Release);
            }
            Classification::NotApplicable => {
                self.not_applicable.fetch_add(1, Ordering::Release);
            }
        }
        // AcqRel chains release edges across concurrent writers so an Acquire
        // load of `ingested_total` observes every bucket write that contributed.
        self.ingested_total.fetch_add(1, Ordering::AcqRel);
    }

    /// Reads the total and per-bucket counters.
    #[must_use]
    pub fn snapshot(&self) -> WatchSnapshot {
        let ingested_total = self.ingested_total.load(Ordering::Acquire);
        let memory_safety_prevented = self.memory_safety_prevented.load(Ordering::Acquire);
        let logic_or_concurrency = self.logic_or_concurrency.load(Ordering::Acquire);
        let perf_candidate = self.perf_candidate.load(Ordering::Acquire);
        let not_applicable = self.not_applicable.load(Ordering::Acquire);
        WatchSnapshot {
            ingested_total,
            memory_safety_prevented,
            logic_or_concurrency,
            perf_candidate,
            not_applicable,
        }
    }
}

impl Default for AtomicWatchState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ratchet_allows_monotonic_improvement_and_rejects_regressions() {
        let prev = CveRatchet {
            open_unclassified: 0,
            open_logic_or_concurrency: 3,
            verified_regressions: 10,
            memory_safety_prevented_total: 25,
        };
        let improved = CveRatchet {
            open_unclassified: 0,
            open_logic_or_concurrency: 2,
            verified_regressions: 11,
            memory_safety_prevented_total: 27,
        };
        assert_eq!(evaluate_ratchet_step(&prev, &improved), Ok(()));
        assert_eq!(evaluate_ratchet_step(&prev, &prev), Ok(()));

        let mut bad_unclassified = improved;
        bad_unclassified.open_unclassified = 1;
        assert_eq!(
            evaluate_ratchet_step(&prev, &bad_unclassified),
            Err(UpstreamWatchError::RatchetRegression)
        );

        let mut bad_open = improved;
        bad_open.open_logic_or_concurrency = 4;
        assert_eq!(
            evaluate_ratchet_step(&prev, &bad_open),
            Err(UpstreamWatchError::RatchetRegression)
        );

        let mut bad_verified = improved;
        bad_verified.verified_regressions = 9;
        assert_eq!(
            evaluate_ratchet_step(&prev, &bad_verified),
            Err(UpstreamWatchError::RatchetRegression)
        );

        let mut bad_prevented = improved;
        bad_prevented.memory_safety_prevented_total = 24;
        assert_eq!(
            evaluate_ratchet_step(&prev, &bad_prevented),
            Err(UpstreamWatchError::RatchetRegression)
        );
    }

    #[test]
    fn atomic_watch_state_counts_all_buckets() {
        let state = AtomicWatchState::new();
        state.record(Classification::MemorySafetyPrevented);
        state.record(Classification::LogicOrConcurrencyRelevant);
        state.record(Classification::PerfOptimizationCandidate);
        state.record(Classification::NotApplicable);
        let snap = state.snapshot();
        assert_eq!(snap.ingested_total, 4);
        assert_eq!(snap.memory_safety_prevented, 1);
        assert_eq!(snap.logic_or_concurrency, 1);
        assert_eq!(snap.perf_candidate, 1);
        assert_eq!(snap.not_applicable, 1);
    }
}
