//! CUDA 13.x / legacy CUDA 11.x-12.x ABI compatibility checks and
//! `VK_KHR_cooperative_matrix` cross-vendor fallback/precision guards
//! (`DAB-607`, `DAB-623`).

use crate::EcosystemError;

/// Minimum PTX ISA version (x10) for CUDA 11.x legacy workloads (`7.0`).
pub const CUDA_11_MIN_PTX_ISA: u16 = 70;
/// Minimum PTX ISA version (x10) for CUDA 12.x workloads (`8.0`).
pub const CUDA_12_MIN_PTX_ISA: u16 = 80;
/// Minimum PTX ISA version (x10) for CUDA 13.x (`cu130`) workloads (`8.7`).
pub const CUDA_13_MIN_PTX_ISA: u16 = 87;
/// RTX 4090 Ada compute capability (`sm_89`).
pub const SM_ADA_RTX4090: u16 = 89;
/// Blackwell compute capability (`sm_100`).
pub const SM_BLACKWELL: u16 = 100;
/// Maximum supported cooperative-matrix tile edge length.
pub const MAX_COOPMAT_TILE_DIM: u16 = 64;

/// CUDA toolkit ABI generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CudaGeneration {
    /// Legacy CUDA 11.x ABI.
    Cuda11Legacy,
    /// CUDA 12.x ABI.
    Cuda12,
    /// CUDA 13.x (`cu130`) ABI.
    Cuda13,
}

impl CudaGeneration {
    /// Minimum PTX ISA version (x10) required for this generation.
    #[must_use]
    pub const fn min_ptx_isa(self) -> u16 {
        match self {
            Self::Cuda11Legacy => CUDA_11_MIN_PTX_ISA,
            Self::Cuda12 => CUDA_12_MIN_PTX_ISA,
            Self::Cuda13 => CUDA_13_MIN_PTX_ISA,
        }
    }
}

/// Declared CUDA runtime/driver compatibility profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CudaAbiProfile {
    /// Target CUDA generation.
    pub generation: CudaGeneration,
    /// Advertised PTX ISA version (x10, e.g. `87` for `PTX 8.7`).
    pub ptx_isa_x10: u16,
    /// Maximum supported compute capability (`sm_XX`, e.g. `89`, `100`).
    pub max_sm_arch: u16,
    /// Whether `cu130` CUDA 13.x export symbols are present.
    pub has_cu130_symbols: bool,
    /// Whether legacy CUDA 11.x/12.x ABI shims are enabled.
    pub has_legacy_compat: bool,
}

/// Validates a CUDA 13.x or legacy CUDA 11.x/12.x launch requirement against `profile`.
pub const fn validate_cuda_abi_compat(
    profile: CudaAbiProfile,
    requested_sm: u16,
    required_ptx_x10: u16,
) -> Result<(), EcosystemError> {
    if requested_sm == 0 || requested_sm > profile.max_sm_arch {
        return Err(EcosystemError::InvalidManifest {
            reason: "requested SM architecture exceeds backend capability",
        });
    }
    if profile.ptx_isa_x10 < profile.generation.min_ptx_isa() {
        return Err(EcosystemError::InvalidManifest {
            reason: "profile PTX ISA below generation minimum",
        });
    }
    if required_ptx_x10 > profile.ptx_isa_x10 {
        return Err(EcosystemError::InvalidManifest {
            reason: "required PTX ISA exceeds profile capability",
        });
    }
    match profile.generation {
        CudaGeneration::Cuda13 => {
            if !profile.has_cu130_symbols {
                return Err(EcosystemError::InvalidManifest {
                    reason: "CUDA 13.x requires cu130 symbol exports",
                });
            }
        }
        CudaGeneration::Cuda11Legacy | CudaGeneration::Cuda12 => {
            if !profile.has_legacy_compat {
                return Err(EcosystemError::InvalidManifest {
                    reason: "legacy CUDA 11/12 ABI compatibility disabled",
                });
            }
        }
    }
    Ok(())
}

/// Cross-vendor Vulkan ICD target matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuVendorIcd {
    /// NVIDIA RTX 4090 (`AD102`, `sm_89`).
    NvidiaRtx4090,
    /// AMD RADV (`RDNA 2/3/4`).
    AmdRadv,
    /// Mesa Lavapipe deterministic software Vulkan.
    MesaLavapipe,
}

/// Cooperative-matrix precision mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopMatPrecision {
    /// FP16 inputs with FP32 accumulation.
    Fp16Fp32Accum,
    /// BF16 inputs with FP32 accumulation.
    Bf16Fp32Accum,
    /// INT8 inputs with INT32 accumulation.
    Int8Int32Accum,
    /// Full FP32 reference software path.
    Fp32Software,
}

/// Cooperative-matrix tile shape `(M, N, K)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatShape {
    /// Tile M dimension.
    pub m: u16,
    /// Tile N dimension.
    pub n: u16,
    /// Tile K dimension.
    pub k: u16,
}

impl CoopMatShape {
    /// Returns `true` when all tile dimensions are within `1..=MAX_COOPMAT_TILE_DIM`
    /// and multiples of 8 (or `16`/`8`/`32`).
    #[must_use]
    pub const fn is_valid_hw_tile(self) -> bool {
        self.m > 0
            && self.n > 0
            && self.k > 0
            && self.m <= MAX_COOPMAT_TILE_DIM
            && self.n <= MAX_COOPMAT_TILE_DIM
            && self.k <= MAX_COOPMAT_TILE_DIM
            && self.m.is_multiple_of(8)
            && self.n.is_multiple_of(8)
            && self.k.is_multiple_of(8)
    }
}

/// Selected cooperative-matrix execution path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopMatPath {
    /// Native `VK_KHR_cooperative_matrix` hardware MMA.
    HardwareCoopMat,
    /// Shared-memory tiled compute shader fallback.
    SharedTileFallback,
    /// Deterministic scalar FP32 reference fallback.
    SoftwareScalarFallback,
}

/// Verified cooperative-matrix execution and precision tolerance plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatExecutionPlan {
    /// Selected execution path.
    pub path: CoopMatPath,
    /// Effective numeric precision.
    pub effective_precision: CoopMatPrecision,
    /// Maximum allowed absolute error in basis points.
    pub max_abs_err_bps: u32,
}

/// Selects a cross-vendor `VK_KHR_cooperative_matrix` execution plan fail-closed.
///
/// Mesa Lavapipe and disabled-extension backends never claim [`CoopMatPath::HardwareCoopMat`].
#[must_use]
pub const fn select_coopmat_plan(
    vendor: GpuVendorIcd,
    requested: CoopMatPrecision,
    shape: CoopMatShape,
    khr_coopmat_enabled: bool,
) -> CoopMatExecutionPlan {
    if !shape.is_valid_hw_tile() {
        return CoopMatExecutionPlan {
            path: CoopMatPath::SoftwareScalarFallback,
            effective_precision: CoopMatPrecision::Fp32Software,
            max_abs_err_bps: 0,
        };
    }
    let max_err = match requested {
        CoopMatPrecision::Int8Int32Accum | CoopMatPrecision::Fp32Software => 0,
        CoopMatPrecision::Fp16Fp32Accum => 10,
        CoopMatPrecision::Bf16Fp32Accum => 25,
    };
    if !khr_coopmat_enabled || matches!(vendor, GpuVendorIcd::MesaLavapipe) {
        return CoopMatExecutionPlan {
            path: CoopMatPath::SharedTileFallback,
            effective_precision: requested,
            max_abs_err_bps: max_err,
        };
    }
    match requested {
        CoopMatPrecision::Fp32Software => CoopMatExecutionPlan {
            path: CoopMatPath::SharedTileFallback,
            effective_precision: CoopMatPrecision::Fp32Software,
            max_abs_err_bps: 0,
        },
        _ => CoopMatExecutionPlan {
            path: CoopMatPath::HardwareCoopMat,
            effective_precision: requested,
            max_abs_err_bps: max_err,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuda13_and_legacy_abi_validation() {
        let cu13 = CudaAbiProfile {
            generation: CudaGeneration::Cuda13,
            ptx_isa_x10: 87,
            max_sm_arch: SM_BLACKWELL,
            has_cu130_symbols: true,
            has_legacy_compat: true,
        };
        assert!(validate_cuda_abi_compat(cu13, SM_ADA_RTX4090, 87).is_ok());
        assert!(validate_cuda_abi_compat(cu13, 120, 87).is_err());

        let mut no_cu130 = cu13;
        no_cu130.has_cu130_symbols = false;
        assert!(validate_cuda_abi_compat(no_cu130, SM_ADA_RTX4090, 87).is_err());

        let cu11 = CudaAbiProfile {
            generation: CudaGeneration::Cuda11Legacy,
            ptx_isa_x10: 75,
            max_sm_arch: SM_ADA_RTX4090,
            has_cu130_symbols: false,
            has_legacy_compat: true,
        };
        assert!(validate_cuda_abi_compat(cu11, SM_ADA_RTX4090, 70).is_ok());
        assert!(validate_cuda_abi_compat(cu11, SM_ADA_RTX4090, 80).is_err());
    }

    #[test]
    fn coopmat_cross_vendor_fallback_never_lies_about_hw() {
        let tile = CoopMatShape {
            m: 16,
            n: 16,
            k: 16,
        };
        assert_eq!(
            select_coopmat_plan(
                GpuVendorIcd::NvidiaRtx4090,
                CoopMatPrecision::Fp16Fp32Accum,
                tile,
                true,
            )
            .path,
            CoopMatPath::HardwareCoopMat
        );
        assert_eq!(
            select_coopmat_plan(
                GpuVendorIcd::AmdRadv,
                CoopMatPrecision::Bf16Fp32Accum,
                tile,
                true,
            )
            .max_abs_err_bps,
            25
        );
        assert_eq!(
            select_coopmat_plan(
                GpuVendorIcd::MesaLavapipe,
                CoopMatPrecision::Fp16Fp32Accum,
                tile,
                true,
            )
            .path,
            CoopMatPath::SharedTileFallback
        );
        let bad = CoopMatShape { m: 0, n: 16, k: 16 };
        assert_eq!(
            select_coopmat_plan(
                GpuVendorIcd::NvidiaRtx4090,
                CoopMatPrecision::Int8Int32Accum,
                bad,
                true,
            )
            .path,
            CoopMatPath::SoftwareScalarFallback
        );
    }
}
