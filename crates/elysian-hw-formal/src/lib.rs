//! Clean-room formal hardware verification and equivalence checking engine
//! (`DAB-1440`, `M25.4`).
//!
//! Zero runtime dependencies, zero `unsafe` code, and zero GPL/CDDL source code.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bmc;
pub mod export;
pub mod latch;
pub mod lec;
pub mod pdr;
pub mod sat;
pub mod ts;

pub use bmc::{BmcConfig, BmcResult, MAX_BMC_DEPTH, run_bmc, verify_counterexample};
pub use export::{
    ExportError, export_lean4_obligation, export_verus_obligation, sanitize_identifier,
};
pub use latch::{AtomicVerificationLatch, VerificationOutcome};
pub use lec::{LecConfig, LecKind, LecResult, check_combinational_lec, check_sequential_lec_kind};
pub use pdr::{
    MAX_OBLIGATIONS, MAX_PDR_FRAMES, PdrConfig, PdrResult, run_pdr, verify_inductive_invariant,
};
pub use sat::{
    CdclSolver, Clause, CnfFormula, Lit, MAX_CLAUSES, MAX_CONFLICTS, MAX_LEARNED_CLAUSES, MAX_VARS,
    SatResult, SolverConfig, verify_model,
};
pub use ts::{BoolOp, Circuit, CircuitError, MAX_EXPR_NODES, TransitionSystem};
