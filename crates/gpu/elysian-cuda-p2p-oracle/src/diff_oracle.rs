//! Differential Linux 7.4 vs Elysia latency/throughput oracle using pure
//! integer / basis-point arithmetic (zero floating point, zero `unsafe`).

/// One basis point is `1 / 10_000` (0.01%).
pub const BPS_SCALE: u64 = 10_000;

/// Verdict returned by a differential oracle comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleVerdict {
    /// Candidate met or beat the reference within allowed regression budget.
    Pass,
    /// Candidate exceeded soft warning budget but stayed within hard failure limit.
    Warn,
    /// Candidate regressed beyond hard failure budget or input was invalid.
    Fail,
    /// Insufficient samples collected to declare pass/fail.
    Incomplete,
}

/// Nearest-rank percentile summary (nanoseconds or microseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencySummary {
    /// Number of valid samples summarized.
    pub count: usize,
    /// Minimum observed latency.
    pub min: u64,
    /// Median (p50) latency.
    pub p50: u64,
    /// 99th percentile latency.
    pub p99: u64,
    /// 99.99th percentile latency.
    pub p9999: u64,
    /// Maximum observed latency.
    pub max: u64,
}

/// Computes nearest-rank percentile index for `sorted_len` samples and `permille` (`1..=10000` bps).
#[must_use]
pub const fn percentile_index_bps(sorted_len: usize, quantile_bps: u64) -> Option<usize> {
    if sorted_len == 0 || quantile_bps == 0 || quantile_bps > BPS_SCALE {
        return None;
    }
    let Some(num) = (sorted_len as u64).checked_mul(quantile_bps) else {
        return None;
    };
    let rank = num.div_ceil(BPS_SCALE);
    if rank == 0 {
        return Some(0);
    }
    let idx = (rank - 1) as usize;
    if idx >= sorted_len {
        Some(sorted_len - 1)
    } else {
        Some(idx)
    }
}

/// Summarizes an already-sorted non-empty slice of latency samples.
///
/// Returns `None` if `sorted` is empty or not monotonically non-decreasing.
#[must_use]
pub fn summarize_sorted_latencies(sorted: &[u64]) -> Option<LatencySummary> {
    if sorted.is_empty() {
        return None;
    }
    let mut i = 1;
    while i < sorted.len() {
        if sorted[i] < sorted[i - 1] {
            return None;
        }
        i += 1;
    }
    let p50_i = percentile_index_bps(sorted.len(), 5_000)?;
    let p99_i = percentile_index_bps(sorted.len(), 9_900)?;
    let p9999_i = percentile_index_bps(sorted.len(), 9_999)?;
    Some(LatencySummary {
        count: sorted.len(),
        min: sorted[0],
        p50: sorted[p50_i],
        p99: sorted[p99_i],
        p9999: sorted[p9999_i],
        max: sorted[sorted.len() - 1],
    })
}

/// Regression budget for latency comparisons (lower is better).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegressionBudget {
    /// Allowed slowdown before emitting [`OracleVerdict::Warn`] (in bps, e.g. `500` = +5%).
    pub warn_regression_bps: u64,
    /// Hard slowdown limit before emitting [`OracleVerdict::Fail`] (in bps, e.g. `1000` = +10%).
    pub fail_regression_bps: u64,
}

/// Signed delta in basis points of `(candidate - reference) / reference`.
///
/// Returns `None` when `reference == 0` or arithmetic overflows.
#[must_use]
pub const fn delta_bps(reference: u64, candidate: u64) -> Option<i64> {
    if reference == 0 {
        return None;
    }
    let diff = candidate as i128 - reference as i128;
    let scaled = match diff.checked_mul(BPS_SCALE as i128) {
        Some(v) => v,
        None => return None,
    };
    let ratio = scaled / (reference as i128);
    if ratio > i64::MAX as i128 || ratio < i64::MIN as i128 {
        None
    } else {
        Some(ratio as i64)
    }
}

/// Evaluates candidate latency against Linux 7.4 reference latency (lower is better).
#[must_use]
pub const fn evaluate_latency(
    linux_ref: u64,
    elysia_cand: u64,
    budget: RegressionBudget,
) -> OracleVerdict {
    if linux_ref == 0 || elysia_cand == 0 {
        return OracleVerdict::Incomplete;
    }
    if budget.warn_regression_bps > budget.fail_regression_bps {
        return OracleVerdict::Fail;
    }
    let Some(bps) = delta_bps(linux_ref, elysia_cand) else {
        return OracleVerdict::Fail;
    };
    if bps <= 0 || (bps as u64) <= budget.warn_regression_bps {
        OracleVerdict::Pass
    } else if (bps as u64) <= budget.fail_regression_bps {
        OracleVerdict::Warn
    } else {
        OracleVerdict::Fail
    }
}

/// Evaluates candidate throughput against Linux 7.4 reference throughput (higher is better).
#[must_use]
pub const fn evaluate_throughput(
    linux_ref: u64,
    elysia_cand: u64,
    budget: RegressionBudget,
) -> OracleVerdict {
    if linux_ref == 0 || elysia_cand == 0 {
        return OracleVerdict::Incomplete;
    }
    if budget.warn_regression_bps > budget.fail_regression_bps {
        return OracleVerdict::Fail;
    }
    let Some(bps) = delta_bps(linux_ref, elysia_cand) else {
        return OracleVerdict::Fail;
    };
    if bps >= 0 {
        return OracleVerdict::Pass;
    }
    let drop_bps = bps.unsigned_abs();
    if drop_bps <= budget.warn_regression_bps {
        OracleVerdict::Pass
    } else if drop_bps <= budget.fail_regression_bps {
        OracleVerdict::Warn
    } else {
        OracleVerdict::Fail
    }
}

/// Differential snapshot pairing Linux 7.4 and Elysia P2P / CUDA metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pDiffSnapshot {
    /// Reference Linux 7.4 p99 latency (microseconds).
    pub linux_p99_us: u64,
    /// Candidate Elysia p99 latency (microseconds).
    pub elysia_p99_us: u64,
    /// Reference Linux 7.4 throughput (MiB/s).
    pub linux_mib_s: u64,
    /// Candidate Elysia throughput (MiB/s).
    pub elysia_mib_s: u64,
}

/// Combines latency and throughput verdicts conservatively (worst verdict wins).
#[must_use]
pub const fn combine_verdicts(a: OracleVerdict, b: OracleVerdict) -> OracleVerdict {
    use OracleVerdict::{Fail, Incomplete, Pass, Warn};
    match (a, b) {
        (Fail, _) | (_, Fail) => Fail,
        (Incomplete, _) | (_, Incomplete) => Incomplete,
        (Warn, _) | (_, Warn) => Warn,
        (Pass, Pass) => Pass,
    }
}

/// Evaluates a full P2P differential snapshot against `budget`.
#[must_use]
pub const fn evaluate_p2p_snapshot(
    snap: P2pDiffSnapshot,
    budget: RegressionBudget,
) -> OracleVerdict {
    let lat = evaluate_latency(snap.linux_p99_us, snap.elysia_p99_us, budget);
    let tput = evaluate_throughput(snap.linux_mib_s, snap.elysia_mib_s, budget);
    combine_verdicts(lat, tput)
}
