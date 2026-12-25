//! Pure-safe end-to-end deployment oracle (`DAB-1061`, `DAB-1055`).
//!
//! Models and drives the complete M18 workflow with `#![forbid(unsafe_code)]`:
//! - [`stages`]: 9-stage monotonic pipeline (`elygit` checkout, Zed ACP + voice
//!   transcript, `elysian-agent-guardrails` gated edit, ElyLD/ElyMalloc build,
//!   pre-action ZFS snapshot, transactional `(re)deploy`, QEMU/KVM Skydive
//!   Guide/Execute smoke, synthetic fault injection, automatic ZFS rollback).
//! - [`latch`]: Lock-free single-word snapshot/fault/rollback latch with an
//!   absorbing seal bit (verified under Loom DPOR).
//! - [`report`]: Deterministic canonical `elyos-e2e-deploy-oracle/v1` JSON
//!   report emitter with strict RFC 8259 string escaping.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod latch;
pub mod report;
pub mod stages;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use elysian_acp_agent::AcpError;
pub use elysian_agent_guardrails::{DeployPhase, GuardrailError};
pub use elysian_skydive_overlay::OverlayError;
pub use latch::{
    LatchPhase, LatchSnapshot, MAX_LATCH_SNAPSHOT_ID, SnapshotRollbackLatch, pack_latch,
    unpack_latch,
};
pub use report::{
    REPORT_SCHEMA, REPORT_SCHEMA_VERSION, escape_json_str, render_oracle_report_json,
};
pub use stages::{
    FaultKind, OracleReport, OracleStage, OverallStatus, PipelineConfig, STAGE_COUNT, StageOutcome,
    StageRecord, is_valid_commit_oid, run_e2e_scenario, stage_transition_valid,
};

/// Unified fail-closed error returned by `elysian-e2e-deploy-oracle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleError {
    /// Invalid or non-hex `elygit` commit object identifier.
    InvalidCommitOid,
    /// Invalid ACP session state transition.
    InvalidAcpTransition,
    /// Underlying guardrail violation (capability, HITL token, kill switch, taint, or ZFS TX).
    Guardrail(GuardrailError),
    /// Skydive overlay safety violation (e.g. input injection in Guide mode).
    Overlay(OverlayError),
    /// Build profile did not activate required ElyLD linker or ElyMalloc allocator.
    BuildProfileIncomplete {
        /// Whether ElyLD was active.
        elyld_active: bool,
        /// Whether ElyMalloc was active.
        elymalloc_active: bool,
    },
    /// Non-monotonic or illegal oracle pipeline stage transition.
    InvalidStageTransition {
        /// Current stage tag.
        from: u8,
        /// Requested next stage tag.
        to: u8,
    },
    /// Rollback completed with a snapshot ID different from the pinned pre-deploy snapshot.
    RollbackSnapshotMismatch {
        /// Pinned pre-deploy snapshot ID.
        expected: u64,
        /// Restored snapshot ID returned by the transaction machine.
        observed: Option<u64>,
    },
    /// Latch snapshot ID is zero or exceeds [`MAX_LATCH_SNAPSHOT_ID`].
    InvalidLatchSnapshotId,
    /// Latch transition is invalid from the current phase or after fault injection.
    InvalidLatchTransition,
    /// Latch has been sealed and rejects all further mutations.
    LatchSealed,
    /// Fault was injected, forbidding commit.
    CommitBlockedByFault,
}

impl From<GuardrailError> for OracleError {
    fn from(err: GuardrailError) -> Self {
        Self::Guardrail(err)
    }
}

impl From<OverlayError> for OracleError {
    fn from(err: OverlayError) -> Self {
        Self::Overlay(err)
    }
}
