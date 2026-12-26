//! Pure-safe PyTorch CUDA (`test_cuda`, `test_nn`, `test_linalg`, `test_ops`)
//! and Triton/cuTile conformance harness built on `elysian-cuda-vk-core`,
//! `elysian-cuda-ml-libs`, and `elysian-cuda-ecosystem` (`DAB-1085`, `DAB-1081`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi_compat;
pub mod allocator;
pub mod coopmat_parity;
pub mod numerics;
pub mod report;
pub mod sass_parity;
pub mod streams;
pub mod triton_cutile;

#[cfg(kani)]
mod kani_abi_compat;
#[cfg(kani)]
mod kani_coopmat_parity;
#[cfg(kani)]
mod kani_proofs;
#[cfg(kani)]
mod kani_sass_parity;
#[cfg(all(test, loom))]
mod loom_tests;

use core::fmt;

pub use allocator::{
    ALLOC_ALIGN_BYTES, AllocatorStats, CachingAllocator, MAX_ARENA_SEGMENTS, PoolClass,
    SMALL_POOL_THRESHOLD_BYTES, can_coalesce_pair, round_up_block_size,
};
pub use numerics::{
    CaseOutcome, SuiteCategory, run_test_linalg_suite, run_test_nn_suite, run_test_ops_suite,
};
pub use report::{
    CONFORMANCE_SCHEMA_VERSION, ConformanceReport, MAX_PASS_RATE_BPS, check_monotonic_improvement,
    compute_pass_rate_bps, run_full_conformance_suite,
};
pub use streams::{
    AtomicSuiteLatch, CaptureGraph, GraphNode, GraphNodeKind, LATCH_COUNTER_BITS,
    LATCH_COUNTER_MAX, LATCH_FINALIZED_SHIFT, LatchSnapshot, MAX_EVENTS, MAX_GRAPH_NODES,
    MAX_STREAMS, StreamEventModel, has_self_loop,
};
pub use triton_cutile::{LoweringTarget, TritonCutileCheck, run_triton_cutile_suite};

/// Errors produced by the PyTorch CUDA and Triton/cuTile conformance harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConformanceError {
    /// Requested allocation size was zero or overflowed alignment.
    InvalidAllocation {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// Pointer did not match a live block or was already freed.
    InvalidPointer {
        /// Offending device pointer value.
        ptr: u64,
    },
    /// Backing virtual address table ran out of capacity or rejected an operation.
    ArenaExhausted {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// Stream, event, or CUDA Graph handle was missing or out of bounds.
    InvalidHandle {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// CUDA Graph capture detected a self-loop or dependency cycle.
    GraphCycleDetected {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// Underlying ML library evaluator returned an error.
    MlLibraryFailure {
        /// Formatted failure summary.
        detail: String,
    },
    /// Numerical tolerance check failed or encountered NaN/Inf.
    ToleranceFailure {
        /// Name of the failing test case.
        case_name: &'static str,
        /// Formatted failure summary.
        detail: String,
    },
    /// Triton or cuTile PTX lowering compatibility check failed unexpectedly.
    LoweringFailure {
        /// Name of the failing kernel pattern.
        kernel_name: &'static str,
        /// Formatted failure summary.
        detail: String,
    },
}

impl fmt::Display for ConformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAllocation { reason } => write!(f, "invalid allocation: {reason}"),
            Self::InvalidPointer { ptr } => write!(f, "invalid or freed pointer: {ptr:#x}"),
            Self::ArenaExhausted { reason } => write!(f, "arena exhausted: {reason}"),
            Self::InvalidHandle { reason } => write!(f, "invalid handle: {reason}"),
            Self::GraphCycleDetected { reason } => write!(f, "graph cycle detected: {reason}"),
            Self::MlLibraryFailure { detail } => write!(f, "ML library failure: {detail}"),
            Self::ToleranceFailure { case_name, detail } => {
                write!(f, "tolerance failure in {case_name}: {detail}")
            }
            Self::LoweringFailure {
                kernel_name,
                detail,
            } => write!(f, "lowering failure in {kernel_name}: {detail}"),
        }
    }
}

impl std::error::Error for ConformanceError {}
