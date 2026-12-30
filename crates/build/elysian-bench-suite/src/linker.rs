//! `ElyLD` vs `LLD`/`Mold` link-time comparison and fail-closed regression-ratchet
//! verification.

use crate::BenchSuiteError;
use crate::workload::{BPS_SCALE, is_within_regression_budget, latency_regression_bps};

/// Linker implementation measured by a [`LinkerSample`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkerKind {
    /// Elysian Realm's pure-Rust `ElyLD` linker.
    ElyLd,
    /// LLVM `ld.lld`.
    Lld,
    /// `mold` linker.
    Mold,
}

impl LinkerKind {
    /// Stable lowercase JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElyLd => "elyld",
            Self::Lld => "lld",
            Self::Mold => "mold",
        }
    }
}

/// Measured link invocation sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkerSample {
    /// Target workload name (for example `"kernel_vmlinux"`).
    pub workload_name: &'static str,
    /// Linker executable class.
    pub linker: LinkerKind,
    /// End-to-end link wall-clock duration in milliseconds.
    pub wall_ms: u64,
    /// Peak RSS in MiB.
    pub peak_rss_mib: u64,
    /// Emitted output binary size in bytes.
    pub output_bytes: u64,
}

/// Regression ratchet baseline pinned for one `ElyLD` link workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkerRatchetBaseline {
    /// Target workload name matching [`LinkerSample::workload_name`].
    pub workload_name: &'static str,
    /// Pinned baseline wall-clock duration for `ElyLD` in milliseconds.
    pub baseline_elyld_wall_ms: u64,
    /// Pinned baseline peak RSS in MiB.
    pub baseline_peak_rss_mib: u64,
    /// Maximum allowed wall-clock regression above baseline in bps.
    pub max_regression_bps: u64,
}

/// Verdict produced by [`evaluate_linker_pair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkerVerdict {
    /// Workload identifier.
    pub workload_name: &'static str,
    /// Competitor linker compared against `ElyLD`.
    pub competitor: LinkerKind,
    /// Signed `ElyLD` vs competitor wall-clock delta in bps.
    pub vs_competitor_bps: i64,
    /// Signed `ElyLD` vs pinned baseline wall-clock delta in bps.
    pub vs_baseline_bps: i64,
    /// True iff `ElyLD` wall time and RSS stayed within pinned ratchet bounds.
    pub ratchet_passed: bool,
}

/// Returns `true` iff `current_ms` stays within `max_regression_bps` of `baseline_ms`.
///
/// Fails closed if either value is zero.
#[must_use]
pub const fn check_linker_ratchet(
    current_ms: u64,
    baseline_ms: u64,
    max_regression_bps: u64,
) -> bool {
    is_within_regression_budget(current_ms, baseline_ms, max_regression_bps)
}

/// Compares an `ElyLD` link sample against both a competitor (`LLD`/`Mold`) and
/// the pinned [`LinkerRatchetBaseline`].
pub fn evaluate_linker_pair(
    elyld: &LinkerSample,
    competitor: &LinkerSample,
    ratchet: &LinkerRatchetBaseline,
) -> Result<LinkerVerdict, BenchSuiteError> {
    if elyld.linker != LinkerKind::ElyLd {
        return Err(BenchSuiteError::InvalidSample {
            reason: "first sample must be LinkerKind::ElyLd",
        });
    }
    if elyld.workload_name != competitor.workload_name {
        return Err(BenchSuiteError::WorkloadMismatch {
            expected: elyld.workload_name,
            actual: competitor.workload_name,
        });
    }
    if elyld.workload_name != ratchet.workload_name {
        return Err(BenchSuiteError::WorkloadMismatch {
            expected: elyld.workload_name,
            actual: ratchet.workload_name,
        });
    }
    if elyld.wall_ms == 0
        || competitor.wall_ms == 0
        || ratchet.baseline_elyld_wall_ms == 0
        || ratchet.baseline_peak_rss_mib == 0
    {
        return Err(BenchSuiteError::InvalidSample {
            reason: "linker wall times and RSS baseline must be non-zero",
        });
    }

    let vs_competitor_bps =
        latency_regression_bps(elyld.wall_ms, competitor.wall_ms).unwrap_or(i64::MAX);
    let vs_baseline_bps =
        latency_regression_bps(elyld.wall_ms, ratchet.baseline_elyld_wall_ms).unwrap_or(i64::MAX);
    let wall_ok = check_linker_ratchet(
        elyld.wall_ms,
        ratchet.baseline_elyld_wall_ms,
        ratchet.max_regression_bps,
    );
    let rss_ok = is_within_regression_budget(
        elyld.peak_rss_mib,
        ratchet.baseline_peak_rss_mib,
        BPS_SCALE / 10,
    );

    Ok(LinkerVerdict {
        workload_name: elyld.workload_name,
        competitor: competitor.linker,
        vs_competitor_bps,
        vs_baseline_bps,
        ratchet_passed: wall_ok && rss_ok,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn linker_ratchet_accepts_improvement_and_rejects_regression() {
        let ratchet = LinkerRatchetBaseline {
            workload_name: "kernel_vmlinux",
            baseline_elyld_wall_ms: 1000,
            baseline_peak_rss_mib: 512,
            max_regression_bps: 500,
        };
        let lld = LinkerSample {
            workload_name: "kernel_vmlinux",
            linker: LinkerKind::Lld,
            wall_ms: 900,
            peak_rss_mib: 480,
            output_bytes: 20_000_000,
        };
        let good = LinkerSample {
            workload_name: "kernel_vmlinux",
            linker: LinkerKind::ElyLd,
            wall_ms: 1020,
            peak_rss_mib: 512,
            output_bytes: 20_000_000,
        };
        let ok = evaluate_linker_pair(&good, &lld, &ratchet).unwrap();
        assert!(ok.ratchet_passed);
        assert_eq!(ok.vs_baseline_bps, 200);

        let slow = LinkerSample {
            wall_ms: 1060,
            ..good
        };
        let bad = evaluate_linker_pair(&slow, &lld, &ratchet).unwrap();
        assert!(!bad.ratchet_passed);
    }
}
