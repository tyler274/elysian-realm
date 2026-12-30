//! Pure-safe Zen 5 sub-millisecond hot-swap quiesce profiler and GNU vs
//! `uutils` coreutils differential benchmark harness (`DAB-1431`, `M23.4`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod quiesce;
pub mod uutils_diff;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use quiesce::{
    AtomicBenchCounters, QuiesceStats, SUB_MS_BUDGET_NS, SUB_MS_BUDGET_US,
    is_within_sub_ms_budget_ns, is_within_sub_ms_budget_us, summarize_samples_ns,
};
pub use uutils_diff::{DiffOutcome, MAX_PARITY_BPS, ToolOutput, compare_outputs, parity_bps};
