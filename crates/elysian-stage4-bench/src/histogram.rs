//! Fixed-size, zero-allocation logarithmic latency histogram and hard-RT summaries.

/// Number of logarithmic buckets covering `0..=u64::MAX` nanoseconds.
pub const BUCKET_COUNT: usize = 65;

/// Zero-allocation latency histogram using exact power-of-two upper bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LatencyHistogram {
    buckets: [u64; BUCKET_COUNT],
    total: u64,
    min_ns: u64,
    max_ns: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Creates an empty histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [0; BUCKET_COUNT],
            total: 0,
            min_ns: u64::MAX,
            max_ns: 0,
        }
    }

    /// Maps a nanosecond value to its bucket index in `0..BUCKET_COUNT`.
    ///
    /// Bucket `0` holds `0` ns; bucket `k` (`1..=64`) holds `[2^(k-1), 2^k - 1]`.
    #[must_use]
    pub const fn bucket_index(ns: u64) -> usize {
        if ns == 0 {
            0
        } else {
            (64 - ns.leading_zeros()) as usize
        }
    }

    /// Returns the inclusive upper bound in nanoseconds represented by `bucket`.
    #[must_use]
    pub const fn bucket_upper_bound_ns(bucket: usize) -> u64 {
        if bucket == 0 {
            0
        } else if bucket >= 64 {
            u64::MAX
        } else {
            (1u64 << bucket) - 1
        }
    }

    /// Records a single latency observation in nanoseconds using saturating counters.
    pub fn record(&mut self, ns: u64) {
        let idx = Self::bucket_index(ns);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.total = self.total.saturating_add(1);
        if ns < self.min_ns {
            self.min_ns = ns;
        }
        if ns > self.max_ns {
            self.max_ns = ns;
        }
    }

    /// Merges another histogram into `self` with saturating addition.
    pub fn merge(&mut self, other: &Self) {
        let mut i = 0;
        while i < BUCKET_COUNT {
            self.buckets[i] = self.buckets[i].saturating_add(other.buckets[i]);
            i += 1;
        }
        self.total = self.total.saturating_add(other.total);
        if other.total > 0 {
            if other.min_ns < self.min_ns {
                self.min_ns = other.min_ns;
            }
            if other.max_ns > self.max_ns {
                self.max_ns = other.max_ns;
            }
        }
    }

    /// Returns the total recorded sample count.
    #[must_use]
    pub const fn total_count(&self) -> u64 {
        self.total
    }

    /// Returns the minimum recorded latency in nanoseconds (`0` if empty).
    #[must_use]
    pub const fn min_ns(&self) -> u64 {
        if self.total == 0 { 0 } else { self.min_ns }
    }

    /// Returns the maximum recorded latency in nanoseconds (`0` if empty).
    #[must_use]
    pub const fn max_ns(&self) -> u64 {
        if self.total == 0 { 0 } else { self.max_ns }
    }

    /// Returns the bucket upper-bound estimate (clamped to `max_ns`) for a quantile
    /// specified in basis points (`0..=10_000`, e.g., `5_000` = `p50`, `9_900` = `p99`,
    /// `9_999` = `p99.99`).
    #[must_use]
    pub const fn percentile_upper_ns(&self, bps: u16) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let clamped_bps = if bps > 10_000 { 10_000 } else { bps };
        let rank_u128 = (self.total as u128).saturating_mul(clamped_bps as u128);
        // Ceiling division by 10_000 ensures rank >= 1 for any non-zero bps.
        let mut target = rank_u128.div_ceil(10_000) as u64;
        if target == 0 {
            target = 1;
        }
        let mut cumulative = 0u64;
        let mut idx = 0;
        while idx < BUCKET_COUNT {
            cumulative = cumulative.saturating_add(self.buckets[idx]);
            if cumulative >= target {
                let upper = Self::bucket_upper_bound_ns(idx);
                return if upper > self.max_ns {
                    self.max_ns
                } else {
                    upper
                };
            }
            idx += 1;
        }
        self.max_ns
    }

    /// Counts observations strictly exceeding `deadline_ns` using bucket upper bounds.
    ///
    /// Fails conservatively: any bucket whose upper bound exceeds `deadline_ns`
    /// contributes its full count unless `max_ns <= deadline_ns`.
    #[must_use]
    pub const fn conservative_deadline_misses(&self, deadline_ns: u64) -> u64 {
        if self.total == 0 || self.max_ns <= deadline_ns {
            return 0;
        }
        let mut misses = 0u64;
        let mut idx = 0;
        while idx < BUCKET_COUNT {
            if Self::bucket_upper_bound_ns(idx) > deadline_ns {
                misses = misses.saturating_add(self.buckets[idx]);
            }
            idx += 1;
        }
        misses
    }
}

/// Hard-RT latency summary derived from a [`LatencyHistogram`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RtLatencySummary {
    /// Total samples represented.
    pub total_samples: u64,
    /// Minimum latency in nanoseconds.
    pub min_ns: u64,
    /// Median (`p50`) upper-bound latency in nanoseconds.
    pub p50_ns: u64,
    /// `p99` upper-bound latency in nanoseconds.
    pub p99_ns: u64,
    /// `p99.9` upper-bound latency in nanoseconds.
    pub p999_ns: u64,
    /// `p99.99` upper-bound latency in nanoseconds.
    pub p9999_ns: u64,
    /// Observed maximum latency (`max WCET`) in nanoseconds.
    pub max_ns: u64,
    /// Hard-RT deadline threshold in nanoseconds.
    pub deadline_ns: u64,
    /// Conservative count of observations exceeding `deadline_ns`.
    pub deadline_misses: u64,
    /// `true` iff non-empty, monotone quantiles, zero misses, and `p9999_ns <= deadline_ns`.
    pub determinism_pass: bool,
}

impl RtLatencySummary {
    /// Builds a fail-closed hard-RT latency summary from `hist`.
    #[must_use]
    pub const fn from_histogram(hist: &LatencyHistogram, deadline_ns: u64) -> Self {
        let total_samples = hist.total_count();
        let min_ns = hist.min_ns();
        let p50_ns = hist.percentile_upper_ns(5_000);
        let p99_ns = hist.percentile_upper_ns(9_900);
        let p999_ns = hist.percentile_upper_ns(9_990);
        let p9999_ns = hist.percentile_upper_ns(9_999);
        let max_ns = hist.max_ns();
        let deadline_misses = hist.conservative_deadline_misses(deadline_ns);
        let monotone =
            p50_ns <= p99_ns && p99_ns <= p999_ns && p999_ns <= p9999_ns && p9999_ns <= max_ns;
        let determinism_pass =
            total_samples > 0 && monotone && deadline_misses == 0 && p9999_ns <= deadline_ns;
        Self {
            total_samples,
            min_ns,
            p50_ns,
            p99_ns,
            p999_ns,
            p9999_ns,
            max_ns,
            deadline_ns,
            deadline_misses,
            determinism_pass,
        }
    }
}
