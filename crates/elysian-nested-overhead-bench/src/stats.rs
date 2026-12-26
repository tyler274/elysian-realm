//! Percentile summary statistics, overflow-safe overhead ratio math, and
//! lock-free absorbing telemetry latch.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Maximum ratio reported by [`overhead_bps`] (`100.00x`).
pub const MAX_OVERHEAD_BPS: u64 = 1_000_000;

/// Basis points corresponding to `1.00x` parity.
pub const PARITY_BPS: u64 = 10_000;

/// Absorbing fault bit packed into [`AtomicRunLatch`].
pub const LATCH_FAULT_BIT: u64 = 1u64 << 63;

/// Mask for the 63-bit saturating iteration counter in [`AtomicRunLatch`].
pub const LATCH_COUNT_MASK: u64 = !LATCH_FAULT_BIT;

/// Nearest-rank nanosecond latency percentiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencySummary {
    /// Sample count.
    pub count: usize,
    /// Minimum observed latency in nanoseconds.
    pub min_ns: u64,
    /// Median latency in nanoseconds.
    pub p50_ns: u64,
    /// 95th percentile latency in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile latency in nanoseconds.
    pub p99_ns: u64,
    /// Maximum observed latency in nanoseconds.
    pub max_ns: u64,
}

/// Computes `guest_ns / host_ns` in basis points (`10_000 = 1.00x`), clamped
/// to [`MAX_OVERHEAD_BPS`]. Returns `0` when `host_ns == 0`.
///
/// Uses a `u64` fast path to avoid CBMC `6.11.0` `u128` symbolic division
/// crashes during Kani verification, widening to `u128` only above
/// `u64::MAX / 10_000`.
#[must_use]
pub const fn overhead_bps(host_ns: u64, guest_ns: u64) -> u64 {
    if host_ns == 0 {
        return 0;
    }
    if guest_ns <= u64::MAX / PARITY_BPS {
        let ratio = (guest_ns * PARITY_BPS) / host_ns;
        if ratio > MAX_OVERHEAD_BPS {
            MAX_OVERHEAD_BPS
        } else {
            ratio
        }
    } else {
        let wide = ((guest_ns as u128) * (PARITY_BPS as u128)) / (host_ns as u128);
        if wide > MAX_OVERHEAD_BPS as u128 {
            MAX_OVERHEAD_BPS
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

/// Classification for a `DAB-638` hardware verification gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GateDisposition {
    /// Reproducible and validated inside the L1/L2 nested-SVM lab.
    NestedLabValidated = 0,
    /// Requires physical bare-metal silicon (cannot be closed by emulation).
    BareMetalOnly = 1,
}

/// Returns `true` when `disposition` closes a gate without physical silicon.
#[must_use]
pub const fn is_closed_by_nested_lab(disposition: GateDisposition) -> bool {
    matches!(disposition, GateDisposition::NestedLabValidated)
}

/// Snapshot of [`AtomicRunLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunLatchSnapshot {
    /// Completed benchmark count (63-bit saturating).
    pub completed: u64,
    /// `true` once [`LATCH_FAULT_BIT`] is latched.
    pub faulted: bool,
}

/// Single-word lock-free telemetry latch with an absorbing fault bit.
pub struct AtomicRunLatch {
    word: AtomicU64,
}

impl AtomicRunLatch {
    /// Creates a new zeroed latch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Increments the completed counter without clearing a latched fault.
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

    /// Latches the absorbing fault bit while preserving completed count.
    pub fn record_fault(&self) {
        self.word.fetch_or(LATCH_FAULT_BIT, Ordering::AcqRel);
    }

    /// Loads a consistent snapshot of `(completed, faulted)`.
    #[must_use]
    pub fn snapshot(&self) -> RunLatchSnapshot {
        let word = self.word.load(Ordering::Acquire);
        RunLatchSnapshot {
            completed: word & LATCH_COUNT_MASK,
            faulted: (word & LATCH_FAULT_BIT) != 0,
        }
    }
}

impl Default for AtomicRunLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overhead_bps_covers_fast_and_wide_paths() {
        assert_eq!(overhead_bps(100, 125), 12_500);
        assert_eq!(overhead_bps(0, 125), 0);
        let huge = (u64::MAX / PARITY_BPS) + 1;
        assert_eq!(overhead_bps(huge, huge), PARITY_BPS);
        assert_eq!(overhead_bps(1, u64::MAX), MAX_OVERHEAD_BPS);
        assert!(is_closed_by_nested_lab(GateDisposition::NestedLabValidated));
        assert!(!is_closed_by_nested_lab(GateDisposition::BareMetalOnly));
        assert!(summarize_samples_ns(&[]).is_none());
    }

    #[test]
    fn latch_fault_bit_is_absorbing() {
        let l = AtomicRunLatch::new();
        l.record_ok();
        l.record_fault();
        l.record_ok();
        let snap = l.snapshot();
        assert_eq!(snap.completed, 2);
        assert!(snap.faulted);
    }
}
