//! Pure-safe self-hosted forge CI engine (`DAB-1016`, `DAB-1012`).
//!
//! Builds directly on [`elysian_forge_schema`] and [`elysian_forge_git`] to
//! provide:
//! - Workflow DAG parsing (`.github/workflows/*.yml` subset and native Rust
//!   specs) with deterministic cycle detection and topological scheduling.
//! - Fail-closed owner-only authorization gating for CI triggers.
//! - Ephemeral Firecracker/QEMU KVM runner lifecycle state machine with
//!   cancellation-during-cleanup and guaranteed teardown semantics, plus a
//!   lock-free `AtomicRunnerFence` verified with Loom DPOR.
//! - Cargo-ZFS CAS mount policy enforcing read-only shared caches and strict
//!   path/dataset validation.
//! - Canonical `CiRun` and `CheckRun` status aggregation and reporting.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod cas;
pub mod dag;
pub mod reporter;
pub mod runner;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use auth::{
    CiAuthDecision, CiAuthDenyReason, CiTriggerRequest, MAX_ALLOWED_OWNERS, authorize_ci_raw,
    authorize_ci_run,
};
pub use cas::{
    CasMountKind, CasMountSpec, CasPolicyError, MAX_DATASET_LEN, MAX_MOUNT_PATH_LEN, MountAccess,
    plan_ephemeral_snapshot_name, validate_cas_mount,
};
pub use dag::{
    DagError, JobRunnerKind, JobSpec, MAX_DEPS_PER_JOB, MAX_JOB_ID_LEN, MAX_JOBS,
    MAX_STEPS_PER_JOB, StepSpec, TriggerEvent, WorkflowDag, detect_cycle_and_topo_order,
    is_valid_topo_rank, parse_workflow_yaml, validate_native_pipeline, verify_topo_order,
};
pub use reporter::{
    CiReportBatch, JobOutcome, JobReport, aggregate_ci_status, build_ci_report_batch,
    status_precedence_rank,
};
pub use runner::{
    AtomicRunnerFence, MAX_RUNNER_TIMEOUT_SECS, RunnerBackend, RunnerError, RunnerEvent,
    RunnerMachine, RunnerState, next_runner_state, pack_runner_fence, unpack_runner_fence,
};
