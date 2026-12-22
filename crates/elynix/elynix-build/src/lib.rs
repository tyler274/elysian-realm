//! Pure-safe sandboxed derivation planner, fixed-output derivation (FOD)
//! verifier, and atomic build-queue state machine (`DAB-745`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod fod;
pub mod planner;
pub mod queue;
pub mod sandbox;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use fod::{
    ExpectedFod, FodMode, ct_eq_32, parse_expected_sha256, verify_fod_bytes, verify_fod_nar,
};
pub use planner::plan_build_order;
pub use queue::{BuildQueue, SlotState};
pub use sandbox::{BuildError, SandboxPolicy, SandboxSpec, plan_sandbox};
