//! Pure-safe degraded-mode soak engine (`DAB-1648`, `M35.2`).
//!
//! Composes [`elysian_fault_lab`] and [`elysian_multihop_vfio`] to validate
//! fail-closed recovery invariants across 4-FS crash replay, surprise hot-unplug,
//! multi-hop VFIO revocation, OOM pressure, and NFSv4.2/RDMA link flaps.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod latch;
pub mod scenarios;

pub use latch::{AtomicSoakLatch, SoakHealth};
pub use scenarios::{
    FULL_PASS_BPS, MAX_LINK_FLAPS, MAX_OOM_PRESSURE_PCT, MAX_SOAK_STEPS, SOAK_FS_COUNT,
    SOAK_SCENARIO_COUNT, ScenarioKind, ScenarioResult, SoakFsKind, SoakSuiteReport,
    check_soak_non_regression, compute_pass_bps, evaluate_link_flap_policy,
    evaluate_oom_pressure_policy, run_degraded_soak_suite,
};
