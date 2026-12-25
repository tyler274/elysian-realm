//! Pure-safe ONNX Runtime `CUDAExecutionProvider` operator conformance harness
//! building on `elysian-cuda-ml-libs` and `elysian-cuda-ecosystem` (`DAB-1084`, `DAB-1081`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod catalog;
pub mod determinism;
pub mod ledger;
pub mod runner;
pub mod runtime_matrix;

#[cfg(kani)]
mod kani_determinism;
#[cfg(kani)]
mod kani_proofs;
#[cfg(kani)]
mod kani_runtime_matrix;
#[cfg(all(test, loom))]
mod loom_tests;

use core::fmt;

pub use catalog::{
    ORT_OPERATOR_COUNT, OnnxOpKind, OpSuiteSpec, default_onnx_op_catalog, onnx_op_spec,
};
pub use ledger::{
    ORT_LEDGER_BITS, ORT_LEDGER_FINALIZED_SHIFT, ORT_LEDGER_MAX, OrtLedgerSnapshot, OrtRunLedger,
    ort_ledger_step, pack_ort_ledger, unpack_ort_ledger,
};
pub use runner::{
    OpCaseResult, OrtSuiteReport, run_all_ort_suites, run_op_suite, verify_candidate_f32,
};

/// Errors produced by the ONNX Runtime `CUDAExecutionProvider` conformance harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnnxConformanceError {
    /// Underlying reference evaluator failed.
    ReferenceError {
        /// Operator suite name.
        op: &'static str,
        /// Failure detail.
        detail: String,
    },
    /// Numerical tolerance verification failed or detected NaN/Inf.
    ToleranceFailure {
        /// Operator suite name.
        op: &'static str,
        /// Detail from `elysian-cuda-ecosystem::tolerance`.
        detail: String,
    },
    /// Ratchet ceiling exceeded or regression detected.
    RatchetViolation {
        /// Human-readable reason.
        reason: &'static str,
    },
}

impl fmt::Display for OnnxConformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReferenceError { op, detail } => {
                write!(f, "ORT op {op} reference error: {detail}")
            }
            Self::ToleranceFailure { op, detail } => {
                write!(f, "ORT op {op} tolerance failure: {detail}")
            }
            Self::RatchetViolation { reason } => write!(f, "ORT ratchet violation: {reason}"),
        }
    }
}

impl std::error::Error for OnnxConformanceError {}
