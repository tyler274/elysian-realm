//! Latency summary statistics, overflow-safe speedup ratios, and lock-free
//! absorbing benchmark telemetry.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Default per-stage CPU legality/analysis budget in nanoseconds (`10 ms`).
pub const DEFAULT_STAGE_BUDGET_NS: u64 = 10_000_000;

/// Maximum basis-point speedup ratio (`100.00x`).
pub const MAX_RATIO_BPS: u64 = 1_000_000;

/// Absorbing fault bit stored in [`AtomicBenchLatch`].
pub const LATCH_FAULT_BIT: u64 = 1u64 << 63;

/// Mask of the 63-bit completed-iteration counter inside [`AtomicBenchLatch`].
pub const LATCH_COUNT_MASK: u64 = !LATCH_FAULT_BIT;

/// Summary percentiles computed from nanosecond latency samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencySummary {
    /// Number of recorded samples.
    pub count: usize,
    /// Minimum latency in nanoseconds.
    pub min_ns: u64,
    /// Median latency in nanoseconds.
    pub p50_ns: u64,
    /// 95th percentile latency in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile latency in nanoseconds.
    pub p99_ns: u64,
    /// Maximum latency in nanoseconds.
    pub max_ns: u64,
}

/// Returns `true` when `value_ns` is within `budget_ns` inclusive.
#[must_use]
pub const fn is_within_budget_ns(value_ns: u64, budget_ns: u64) -> bool {
    value_ns <= budget_ns
}

/// Computes `baseline_ns / candidate_ns` in basis points (`10_000 = 1.00x`),
/// clamped to [`MAX_RATIO_BPS`]. Returns `0` when `candidate_ns == 0`.
///
/// Uses a `u64` fast path to avoid CBMC `6.11.0` `u128` symbolic division
/// crashes during Kani verification, widening to `u128` only above
/// `u64::MAX / 10_000`.
#[must_use]
pub const fn speedup_bps(baseline_ns: u64, candidate_ns: u64) -> u64 {
    if candidate_ns == 0 {
        return 0;
    }
    if baseline_ns <= u64::MAX / 10_000 {
        let ratio = (baseline_ns * 10_000) / candidate_ns;
        if ratio > MAX_RATIO_BPS {
            MAX_RATIO_BPS
        } else {
            ratio
        }
    } else {
        let wide = ((baseline_ns as u128) * 10_000u128) / (candidate_ns as u128);
        if wide > MAX_RATIO_BPS as u128 {
            MAX_RATIO_BPS
        } else {
            wide as u64
        }
    }
}

/// Computes nearest-rank percentile statistics over `samples`.
/// Returns `None` if `samples` is empty.
#[must_use]
pub fn summarize_samples_ns(samples: &[u64]) -> Option<LatencySummary> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let idx = |num: usize, den: usize| -> usize {
        let raw = n.saturating_mul(num).div_ceil(den);
        raw.saturating_sub(1).min(n - 1)
    };
    Some(LatencySummary {
        count: n,
        min_ns: sorted[0],
        p50_ns: sorted[idx(50, 100)],
        p95_ns: sorted[idx(95, 100)],
        p99_ns: sorted[idx(99, 100)],
        max_ns: sorted[n - 1],
    })
}

/// Snapshot returned by [`AtomicBenchLatch::snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatchSnapshot {
    /// Total completed iterations (saturating 63-bit counter).
    pub completed: u64,
    /// `true` once any fault event latched [`LATCH_FAULT_BIT`].
    pub faulted: bool,
}

/// Single-word lock-free counter with an absorbing fault bit.
pub struct AtomicBenchLatch {
    word: AtomicU64,
}

impl AtomicBenchLatch {
    /// Creates a zeroed telemetry latch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Increments the completed count without clearing a latched fault.
    pub fn record_ok(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let fault = cur & LATCH_FAULT_BIT;
            let count = (cur & LATCH_COUNT_MASK).saturating_add(1) & LATCH_COUNT_MASK;
            let next = fault | count;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Latches the absorbing fault bit while preserving the completed count.
    pub fn record_fault(&self) {
        self.word.fetch_or(LATCH_FAULT_BIT, Ordering::AcqRel);
    }

    /// Returns a consistent snapshot of `(completed, faulted)`.
    #[must_use]
    pub fn snapshot(&self) -> LatchSnapshot {
        let word = self.word.load(Ordering::Acquire);
        LatchSnapshot {
            completed: word & LATCH_COUNT_MASK,
            faulted: (word & LATCH_FAULT_BIT) != 0,
        }
    }
}

impl Default for AtomicBenchLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_speedup_covers_fast_and_wide_paths() {
        let s = summarize_samples_ns(&[300, 100, 200, 400, 500]).expect("non-empty");
        assert_eq!(s.p50_ns, 300);
        assert!(is_within_budget_ns(s.p99_ns, DEFAULT_STAGE_BUDGET_NS));
        assert_eq!(speedup_bps(500, 100), 50_000);
        assert_eq!(speedup_bps(100, 0), 0);
        let huge = (u64::MAX / 10_000) + 1;
        assert_eq!(speedup_bps(huge, huge), 10_000);
        assert_eq!(speedup_bps(u64::MAX, 1), MAX_RATIO_BPS);
        assert!(summarize_samples_ns(&[]).is_none());
    }

    #[test]
    fn latch_fault_is_absorbing() {
        let latch = AtomicBenchLatch::new();
        latch.record_ok();
        latch.record_fault();
        latch.record_ok();
        let snap = latch.snapshot();
        assert_eq!(snap.completed, 2);
        assert!(snap.faulted);
    }
}
