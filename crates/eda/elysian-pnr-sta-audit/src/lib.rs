//! Pure-safe (`#![forbid(unsafe_code)]`) independent Purple-Team security
//! auditor for Milestones M25 and M26 (`DAB-1439` through `DAB-1444`,
//! `DAB-1213`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit_ledger;
pub mod dfx_audit;
pub mod format_dos_audit;
pub mod placement_audit;
pub mod routing_audit;
pub mod solver_audit;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use audit_ledger::{AtomicPnrAuditLedger, LedgerSnapshot};
pub use dfx_audit::{
    DfxFrameRegion, DfxWriteRequest, is_dfx_frame_write_allowed, validate_dfx_frame_write,
};
pub use format_dos_audit::{
    MAX_FORMAT_BYTES, MAX_NESTING_DEPTH, MAX_SDF_DELAY_PS, MAX_TOKENS,
    validate_constraint_or_trace, validate_sdf_delay_ps,
};
pub use placement_audit::{
    PlacementCell, PlacementSpec, is_placement_cell_valid, rects_overlap, validate_placement_cell,
    validate_placement_score,
};
pub use routing_audit::{
    RouteSegment, is_route_segment_valid, validate_no_pip_short, validate_route_segment,
};
pub use solver_audit::{
    MAX_BMC_DEPTH, MAX_SOLVER_CLAUSES, is_bmc_and_miter_valid, validate_bmc_and_miter,
};

/// Unified fail-closed error returned by `elysian-pnr-sta-audit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PnrAuditError {
    /// GPU placement cell is out of bounds, wrong site type, moved fixed pin, or over capacity.
    IllegalPlacement,
    /// GPU placement score is NaN, infinite, or negative.
    PoisonedScore,
    /// Routing segment creates a short circuit, self-loop, clock leak, DRC violation, or bad BVH index.
    IllegalRoute,
    /// PR/DFX frame write targets a static region, lacks lock/PPLOC, or overflows bounds.
    DfxFrameEscape,
    /// Input `SDF`/`SDC`/`VCD`/`FST` exceeds size, nesting, token, or delay caps.
    FormatDosRejected,
    /// `SDC`/`XDC` constraint attempted forbidden Tcl/shell command execution.
    ConstraintInjection,
    /// Formal solver BMC/LEC miter configuration is unbounded or mismatched.
    InvalidSolverInput,
}
