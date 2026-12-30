//! Pure-safe cross-workload ElyOS vs Linux 7.4 latency/throughput comparison,
//! `ElyMalloc` allocation/leak accounting, and `ElyLD` vs LLD/Mold link-time
//! regression-ratchet suite (`DAB-1037`, `DAB-1025`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod allocator;
pub mod ledger;
pub mod linker;
pub mod report;
pub mod workload;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

use core::fmt;

pub use allocator::{
    AllocAccounting, AllocatorKind, AllocatorVerdict, evaluate_allocator, has_zero_leak,
    metadata_overhead_bps,
};
pub use ledger::{
    AtomicBenchLedger, LEDGER_COUNTER_BITS, LEDGER_COUNTER_MAX, LEDGER_SEALED_SHIFT, LedgerSnapshot,
};
pub use linker::{
    LinkerKind, LinkerRatchetBaseline, LinkerSample, LinkerVerdict, check_linker_ratchet,
    evaluate_linker_pair,
};
pub use report::{BenchSuiteReport, run_offline_synthetic_suite};
pub use workload::{
    BPS_SCALE, EvidenceSource, MAX_DEFAULT_REGRESSION_BPS, WorkloadComparison, WorkloadDomain,
    WorkloadVerdict, evaluate_workload, is_within_regression_budget, latency_regression_bps,
    throughput_ratio_bps,
};

/// Canonical schema identifier emitted by [`BenchSuiteReport::to_json`].
pub const BENCH_SCHEMA_ID: &str = "elyos-bench-suite/v1";

/// Errors returned when constructing or validating benchmark suite inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BenchSuiteError {
    /// A denominator, baseline, or sample duration was zero.
    InvalidSample {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A workload name mismatched between baseline and candidate samples.
    WorkloadMismatch {
        /// Expected workload name.
        expected: &'static str,
        /// Observed workload name.
        actual: &'static str,
    },
}

impl fmt::Display for BenchSuiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSample { reason } => write!(f, "invalid benchmark sample: {reason}"),
            Self::WorkloadMismatch { expected, actual } => {
                write!(f, "workload mismatch: expected={expected}, actual={actual}")
            }
        }
    }
}

impl std::error::Error for BenchSuiteError {}
