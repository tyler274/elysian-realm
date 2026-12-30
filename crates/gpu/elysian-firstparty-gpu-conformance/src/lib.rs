//! Pure-safe first-party GPU application conformance harness (`DAB-1086`, `DAB-1081`).
//!
//! Validates `voicebox-rs`, `calibre-rs`, `elysian-studio`, and
//! `elysian-llm-router` workloads on `elysian-cuda-vk` with zero C/C++ sources,
//! zero committed weights/audio/media, and `#![forbid(unsafe_code)]`:
//! - [`catalog`]: Canonical workload specs, VRAM ceilings, and latency budgets.
//! - [`policy`]: `CC-BY-NC-4.0` commercial gating, budget checks, and zero-leak balance.
//! - [`ledger`]: Lock-free single-word run ledger with absorbing seal latch.
//! - [`report`]: Deterministic canonical JSON conformance report emitter.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod catalog;
pub mod cross_vendor;
pub mod fixpoint_matrix;
pub mod ledger;
pub mod policy;
pub mod report;

#[cfg(kani)]
mod kani_cross_vendor;
#[cfg(kani)]
mod kani_fixpoint_matrix;
#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use catalog::{AppId, FirstPartyWorkload, LicenseClass, WORKLOAD_COUNT, WorkloadSpec};
pub use ledger::{AtomicRunLedger, LedgerSnapshot, pack_ledger, unpack_ledger};
pub use policy::{
    LicenseMode, WorkloadSample, WorkloadStatus, WorkloadVerdict, check_license_allowed,
    evaluate_workload,
};
pub use report::{REPORT_SCHEMA_VERSION, escape_json_str, render_conformance_report_json};

/// Fail-closed violation returned when a workload sample breaks policy or budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConformanceError {
    /// `CC-BY-NC-4.0` workload requested under [`LicenseMode::Commercial`].
    LicenseBlocked,
    /// `CC-BY-NC-4.0` workload run without required attribution.
    MissingAttribution,
    /// Peak VRAM exceeded the workload's configured ceiling.
    VramBudgetExceeded {
        /// Observed peak VRAM in bytes.
        observed: u64,
        /// Configured ceiling in bytes.
        limit: u64,
    },
    /// Observed latency exceeded the workload's budget.
    LatencyBudgetExceeded {
        /// Observed latency in milliseconds.
        observed_ms: u32,
        /// Configured latency budget in milliseconds.
        limit_ms: u32,
    },
    /// Allocated bytes did not equal freed bytes at workload teardown.
    VramByteLeak {
        /// Total bytes allocated.
        alloc_bytes: u64,
        /// Total bytes freed.
        freed_bytes: u64,
    },
    /// Allocation count did not equal free count (leak or double-free).
    VramAllocCountMismatch {
        /// Total allocations made.
        alloc_count: u64,
        /// Total frees performed.
        free_count: u64,
    },
    /// Run ledger was already finalized/sealed.
    LedgerSealed,
    /// Run ledger pass or fail counter reached its 31-bit ceiling.
    LedgerOverflow,
}
