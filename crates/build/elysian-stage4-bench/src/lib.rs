//! Pure-safe Tier 3 differential Linux 7.4 vs Elysia benchmark and telemetry suite.
//!
//! This crate is `#![no_std]`, `#![forbid(unsafe_code)]`, and zero-dependency.
//! Every benchmark row explicitly records its [`EvidenceKind`] so offline synthetic
//! fixture runs are never conflated with bare-metal Tier 3 hardware measurements.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod compare;
pub mod emit;
pub mod histogram;
pub mod pmu;
pub mod schema;

#[cfg(kani)]
mod kani_proofs;

pub use compare::{
    AllocatorCompetitor, AllocatorRow, LinkerCompetitor, LinkerRow, MitigationId,
    MitigationProfile, MitigationRow, StorageProfile, StorageRow, delta_bps, overhead_bps,
    ratio_milli,
};
pub use emit::{escape_json_byte, write_json, write_markdown_tables};
pub use histogram::{BUCKET_COUNT, LatencyHistogram, RtLatencySummary};
pub use pmu::{
    DerivedPmuMetrics, IbsOpSample, PMU_48BIT_MASK, Zen5PmuSample, compute_pmu_metrics,
    pmu_counter_delta_48bit,
};
pub use schema::{
    BenchError, BenchReport, EvidenceKind, PaperId, PlatformTarget, SCHEMA_VERSION,
    synthetic_offline_report,
};
