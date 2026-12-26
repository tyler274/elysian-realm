//! Latency summary statistics, budget comparisons, overflow-safe speedup
//! ratios, and lock-free absorbing benchmark telemetry.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Default PR control-plane framing budget in microseconds (`1 ms`).
pub const DEFAULT_PR_BUDGET_US: u64 = 1_000;

/// Default PR control-plane framing budget in nanoseconds (`1 ms`).
pub const DEFAULT_PR_BUDGET_NS: u64 = 1_000_000;

/// Upper cap for basis-point speedup ratios (`100.00x`).
pub const MAX_RATIO_BPS: u64 = 1_000_000;

/// Absorbing fault bit stored in [`AtomicBenchTelemetry`].
pub const TELEMETRY_FAULTED_BIT: u64 = 1u64 << 63;

/// Mask of the run counter bits stored in [`AtomicBenchTelemetry`].
pub const TELEMETRY_COUNT_MASK: u64 = !TELEMETRY_FAULTED_BIT;

/// Summary percentiles computed from a slice of nanosecond timings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencySummary {
    /// Number of recorded samples.
    pub count: usize,
    /// Minimum observed latency in nanoseconds.
    pub min_ns: u64,
    /// Median (50th percentile) latency in nanoseconds.
    pub p50_ns: u64,
    /// 95th percentile latency in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile latency in nanoseconds.
    pub p99_ns: u64,
    /// Maximum observed latency in nanoseconds.
    pub max_ns: u64,
}

/// Returns `true` when `value_ns` fits within `budget_ns` inclusive.
#[must_use]
pub const fn is_within_budget_ns(value_ns: u64, budget_ns: u64) -> bool {
    value_ns <= budget_ns
}

/// Computes `baseline_ns / candidate_ns` in basis points (`10_000 = 1.00x`),
/// clamped to [`MAX_RATIO_BPS`]. Returns `0` when `candidate_ns == 0`.
///
/// Uses a `u64` fast path to avoid CBMC `6.11.0` `u128` symbolic division
/// crashes during Kani verification.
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
        let raw = (n.saturating_mul(num)).div_ceil(den);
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

/// Snapshot of [`AtomicBenchTelemetry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    /// Total completed benchmark iterations (masked to 63 bits).
    pub completed: u64,
    /// `true` once any fault event latched [`TELEMETRY_FAULTED_BIT`].
    pub faulted: bool,
}

/// Single-word lock-free telemetry counter with an absorbing fault bit.
pub struct AtomicBenchTelemetry {
    word: AtomicU64,
}

impl AtomicBenchTelemetry {
    /// Creates a new zeroed telemetry counter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Records a completed benchmark iteration without clearing a latched fault.
    pub fn record_run(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let fault = cur & TELEMETRY_FAULTED_BIT;
            let count = (cur & TELEMETRY_COUNT_MASK).saturating_add(1) & TELEMETRY_COUNT_MASK;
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
        self.word.fetch_or(TELEMETRY_FAULTED_BIT, Ordering::AcqRel);
    }

    /// Loads a consistent snapshot of the run count and fault bit.
    #[must_use]
    pub fn snapshot(&self) -> TelemetrySnapshot {
        let word = self.word.load(Ordering::Acquire);
        TelemetrySnapshot {
            completed: word & TELEMETRY_COUNT_MASK,
            faulted: (word & TELEMETRY_FAULTED_BIT) != 0,
        }
    }
}

impl Default for AtomicBenchTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_and_computes_speedup_bps() {
        let s = summarize_samples_ns(&[500, 100, 300, 200, 400]).expect("non-empty");
        assert_eq!(s.count, 5);
        assert_eq!(s.min_ns, 100);
        assert_eq!(s.p50_ns, 300);
        assert_eq!(s.max_ns, 500);
        assert!(is_within_budget_ns(s.p99_ns, DEFAULT_PR_BUDGET_NS));
        assert_eq!(speedup_bps(2_000, 1_000), 20_000);
        assert_eq!(speedup_bps(100, 0), 0);
        assert_eq!(speedup_bps(u64::MAX, 1), MAX_RATIO_BPS);
        assert!(summarize_samples_ns(&[]).is_none());
    }

    #[test]
    fn telemetry_fault_is_absorbing() {
        let tel = AtomicBenchTelemetry::new();
        tel.record_run();
        tel.record_fault();
        tel.record_run();
        let snap = tel.snapshot();
        assert_eq!(snap.completed, 2);
        assert!(snap.faulted);
    }
}
