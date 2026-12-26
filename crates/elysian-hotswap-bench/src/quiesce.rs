//! Sub-millisecond hot-swap quiesce latency summarization and lock-free
//! benchmark counters (`DAB-1431`, `M23.4`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// Sub-millisecond hot-swap quiesce latency target in microseconds.
pub const SUB_MS_BUDGET_US: u64 = 1_000;
/// Sub-millisecond target in nanoseconds.
pub const SUB_MS_BUDGET_NS: u64 = 1_000_000;

/// Summary statistics over a non-empty latency sample set (in nanoseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuiesceStats {
    /// Sample count.
    pub count: usize,
    /// Minimum observed latency (ns).
    pub min_ns: u64,
    /// 50th percentile latency (ns).
    pub p50_ns: u64,
    /// 95th percentile latency (ns).
    pub p95_ns: u64,
    /// 99th percentile latency (ns).
    pub p99_ns: u64,
    /// Maximum observed latency (ns).
    pub max_ns: u64,
}

/// Returns `true` if `latency_ns` meets the sub-millisecond quiesce budget.
#[must_use]
pub const fn is_within_sub_ms_budget_ns(latency_ns: u64) -> bool {
    latency_ns <= SUB_MS_BUDGET_NS
}

/// Returns `true` if `latency_us` meets the sub-millisecond quiesce budget.
#[must_use]
pub const fn is_within_sub_ms_budget_us(latency_us: u64) -> bool {
    latency_us <= SUB_MS_BUDGET_US
}

/// Computes `min`, `p50`, `p95`, `p99`, and `max` over `samples` (in ns).
///
/// Returns `None` when `samples` is empty.
#[must_use]
pub fn summarize_samples_ns(samples: &[u64]) -> Option<QuiesceStats> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let pick = |num: usize, den: usize| -> u64 {
        let idx = (sorted.len() - 1).saturating_mul(num) / den;
        sorted[idx]
    };
    Some(QuiesceStats {
        count: sorted.len(),
        min_ns: sorted[0],
        p50_ns: pick(50, 100),
        p95_ns: pick(95, 100),
        p99_ns: pick(99, 100),
        max_ns: sorted[sorted.len() - 1],
    })
}

/// Lock-free benchmark progress counters verified with Loom DPOR.
pub struct AtomicBenchCounters {
    iterations: AtomicU64,
    budget_violations: AtomicU64,
}

impl Default for AtomicBenchCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicBenchCounters {
    /// Initializes both counters to zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            iterations: AtomicU64::new(0),
            budget_violations: AtomicU64::new(0),
        }
    }

    /// Records one measured iteration latency in nanoseconds.
    pub fn record_sample(&self, latency_ns: u64) {
        self.iterations.fetch_add(1, Ordering::AcqRel);
        if !is_within_sub_ms_budget_ns(latency_ns) {
            self.budget_violations.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Returns `(iterations, budget_violations)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.iterations.load(Ordering::Acquire),
            self.budget_violations.load(Ordering::Acquire),
        )
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn summarizes_samples_and_checks_budget() {
        assert_eq!(summarize_samples_ns(&[]), None);
        let samples = [500u64, 100, 300, 200, 400];
        let stats = summarize_samples_ns(&samples).unwrap();
        assert_eq!(stats.count, 5);
        assert_eq!(stats.min_ns, 100);
        assert_eq!(stats.p50_ns, 300);
        assert_eq!(stats.max_ns, 500);
        assert!(stats.p95_ns <= stats.p99_ns && stats.p99_ns <= stats.max_ns);
        assert!(is_within_sub_ms_budget_us(1_000));
        assert!(!is_within_sub_ms_budget_us(1_001));
    }
}
