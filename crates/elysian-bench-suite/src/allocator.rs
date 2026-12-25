//! `ElyMalloc` allocation/free balance, zero-leak verification, and metadata
//! overhead accounting.

use crate::BenchSuiteError;
use crate::workload::BPS_SCALE;

/// Allocator implementation represented by an accounting record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocatorKind {
    /// Elysian Realm's hardened `ElyMalloc` allocator.
    ElyMalloc,
    /// System glibc `malloc` baseline.
    GlibcMalloc,
    /// `jemalloc` comparison baseline.
    Jemalloc,
    /// `mimalloc` comparison baseline.
    Mimalloc,
}

impl AllocatorKind {
    /// Stable lowercase JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElyMalloc => "elymalloc",
            Self::GlibcMalloc => "glibc_malloc",
            Self::Jemalloc => "jemalloc",
            Self::Mimalloc => "mimalloc",
        }
    }
}

/// Captured allocation balance and RSS overhead metrics for one workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocAccounting {
    /// Workload identifier.
    pub workload_name: &'static str,
    /// Allocator measured.
    pub allocator: AllocatorKind,
    /// Total allocation calls issued.
    pub alloc_count: u64,
    /// Total free calls completed.
    pub free_count: u64,
    /// Cumulative bytes allocated.
    pub bytes_allocated: u64,
    /// Cumulative bytes freed.
    pub bytes_freed: u64,
    /// Peak resident set size in bytes.
    pub peak_rss_bytes: u64,
    /// Allocator metadata bytes resident at peak.
    pub metadata_bytes: u64,
}

/// Verdict produced by [`evaluate_allocator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocatorVerdict {
    /// Workload identifier.
    pub workload_name: &'static str,
    /// Allocator measured.
    pub allocator: AllocatorKind,
    /// True iff both allocation counts and byte totals balanced exactly.
    pub zero_leak: bool,
    /// Metadata overhead as a fraction of peak RSS in basis points.
    pub metadata_overhead_bps: u64,
    /// True iff `zero_leak` holds and metadata overhead stayed within budget.
    pub passed: bool,
}

/// Returns `true` iff allocation and free counts and byte totals match exactly
/// (failing closed on any leak or over-free).
#[must_use]
pub const fn has_zero_leak(
    alloc_count: u64,
    free_count: u64,
    bytes_allocated: u64,
    bytes_freed: u64,
) -> bool {
    alloc_count == free_count && bytes_allocated == bytes_freed
}

/// Computes metadata overhead in basis points (`metadata * 10_000 / peak_rss`).
///
/// Returns `None` when `peak_rss_bytes == 0` or `metadata_bytes > peak_rss_bytes`.
#[must_use]
pub const fn metadata_overhead_bps(metadata_bytes: u64, peak_rss_bytes: u64) -> Option<u64> {
    if peak_rss_bytes == 0 || metadata_bytes > peak_rss_bytes {
        return None;
    }
    if metadata_bytes <= u32::MAX as u64 {
        Some((metadata_bytes * BPS_SCALE) / peak_rss_bytes)
    } else {
        Some(((metadata_bytes as u128) * (BPS_SCALE as u128) / (peak_rss_bytes as u128)) as u64)
    }
}

/// Evaluates an [`AllocAccounting`] snapshot against zero-leak and overhead ceilings.
pub fn evaluate_allocator(
    acct: &AllocAccounting,
    max_overhead_bps: u64,
) -> Result<AllocatorVerdict, BenchSuiteError> {
    let overhead = metadata_overhead_bps(acct.metadata_bytes, acct.peak_rss_bytes).ok_or(
        BenchSuiteError::InvalidSample {
            reason: "peak_rss_bytes must be non-zero and >= metadata_bytes",
        },
    )?;
    let zero_leak = has_zero_leak(
        acct.alloc_count,
        acct.free_count,
        acct.bytes_allocated,
        acct.bytes_freed,
    );
    let passed = zero_leak && overhead <= max_overhead_bps;

    Ok(AllocatorVerdict {
        workload_name: acct.workload_name,
        allocator: acct.allocator,
        zero_leak,
        metadata_overhead_bps: overhead,
        passed,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn zero_leak_and_overhead_fail_closed() {
        assert!(has_zero_leak(100, 100, 4096, 4096));
        assert!(!has_zero_leak(100, 99, 4096, 4096));
        assert!(!has_zero_leak(100, 100, 4096, 4095));
        assert_eq!(metadata_overhead_bps(100, 10_000), Some(100));
        assert_eq!(metadata_overhead_bps(100, 0), None);
        assert_eq!(metadata_overhead_bps(101, 100), None);

        let clean = AllocAccounting {
            workload_name: "alloc_churn",
            allocator: AllocatorKind::ElyMalloc,
            alloc_count: 1024,
            free_count: 1024,
            bytes_allocated: 1_048_576,
            bytes_freed: 1_048_576,
            peak_rss_bytes: 2_097_152,
            metadata_bytes: 65_536,
        };
        let v = evaluate_allocator(&clean, 500).unwrap();
        assert!(v.passed);
        assert!(v.zero_leak);
    }
}
