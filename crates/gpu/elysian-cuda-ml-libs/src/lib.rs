//! Clean-room CUDA math/ML library dispatch contracts, cooperative-matrix
//! pipeline selection, and pure-safe CPU reference evaluators (`DAB-1083`, `DAB-1081`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi;
pub mod blas;
pub mod dnn;
pub mod fft;
pub mod nccl;
pub mod nvrtc;
pub mod rng;
pub mod sparse_solver;
pub mod vk_shaders;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

use core::fmt;

pub use abi::{
    DEFAULT_CUDA_ML_API_VERSION, LEDGER_COUNTER_BITS, LEDGER_COUNTER_MAX, LEDGER_FINALIZED_SHIFT,
    ML_LIBRARY_COUNT, MlDispatchLedger, MlLedgerSnapshot, MlLibraryContract, MlLibraryKind,
    default_library_catalog, library_contract,
};
pub use blas::{
    CoopMatSupport, GemmDesc, GemmDtype, GemmPipeline, MAX_GEMM_DIM, MatOp, bf16_gemm_ref,
    fp8_gemm_ref, gemm_strided_batched_ref, hgemm_ref, i8_gemm_ref, plan_gemm_vk_dispatch,
    select_gemm_pipeline, sgemm_ref, validate_gemm_desc,
};
pub use dnn::{
    ActivationKind, Conv2dDesc, activation_ref, avg_pool2d_ref, conv2d_nchw_ref,
    flash_attention_tiled_ref, layernorm_ref, max_pool2d_ref, plan_dnn_vk_dispatch, rmsnorm_ref,
    sdpa_ref, softmax_ref,
};
pub use fft::{
    Complex64, fft_1d_c2r, fft_1d_c64, fft_1d_r2c, fft_1d_radix2_staged_ref, fft_2d_c64,
    fft_3d_c64, fft_stage_count, fft_stage_plan_vk,
};
pub use nvrtc::{MAX_NVRTC_SOURCE_BYTES, NvrtcArtifact, NvrtcCompileOptions, compile_ptx_bridge};
pub use rng::{Philox4x32, XorwowState};
pub use sparse_solver::{
    CsrMatrix, cholesky_factor_solve_ref, csr_spmv_ref, lu_factor_solve_ref, qr_householder_ref,
    svd_jacobi_ref, validate_csr,
};
pub use vk_shaders::{
    ExecutionTarget, MAX_FFT_STAGE_RADIX, MAX_FLASH_TILE_SIZE, MAX_SPIRV_WORDS, ML_SHADER_COUNT,
    SPV_MAGIC, SPV_VERSION_1_6, VulkanMlDispatchPlan, VulkanMlKernelKind, VulkanMlShaderModule,
    div_ceil_workgroups, emit_ml_shader, select_dispatch_target, validate_spirv_words,
};

/// Errors produced by clean-room CUDA ML library contract validation and evaluators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlLibError {
    /// A shape or dimension was zero, non-power-of-two, or exceeded bounds.
    InvalidDimension {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A buffer or slice length did not match the declared descriptor.
    BufferLengthMismatch {
        /// Provided slice length.
        actual: usize,
        /// Required minimum slice length.
        expected: usize,
    },
    /// A CSR sparse matrix structure failed bounds or monotonicity validation.
    InvalidCsr {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A matrix failed singularity or positive-definiteness requirements.
    NumericalFailure {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// An arithmetic overflow occurred while computing element counts or strides.
    Overflow {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// An NVRTC compilation bridge input or option was rejected.
    NvrtcError {
        /// Human-readable reason.
        reason: &'static str,
    },
    /// A requested library symbol or cooperative-matrix configuration is unsupported.
    Unsupported {
        /// Human-readable reason.
        reason: &'static str,
    },
}

impl fmt::Display for MlLibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimension { reason } => write!(f, "invalid dimension: {reason}"),
            Self::BufferLengthMismatch { actual, expected } => {
                write!(
                    f,
                    "buffer length mismatch: actual={actual}, expected={expected}"
                )
            }
            Self::InvalidCsr { reason } => write!(f, "invalid CSR matrix: {reason}"),
            Self::NumericalFailure { reason } => write!(f, "numerical failure: {reason}"),
            Self::Overflow { reason } => write!(f, "arithmetic overflow: {reason}"),
            Self::NvrtcError { reason } => write!(f, "NVRTC bridge error: {reason}"),
            Self::Unsupported { reason } => write!(f, "unsupported: {reason}"),
        }
    }
}

impl std::error::Error for MlLibError {}
