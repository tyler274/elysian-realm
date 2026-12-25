//! PyTorch CUDA 13.x (`cu130`) + legacy CUDA 11/12 ABI dispatch validation and
//! collision-free kernel cache keying across `(RTX 4090, RADV, Lavapipe)`
//! (`DAB-1360`).

use crate::ConformanceError;

/// Vendor bit for NVIDIA RTX 4090 (`AD102`, `sm_89`).
pub const TORCH_VENDOR_NVIDIA: u8 = 1;
/// Vendor bit for AMD RADV.
pub const TORCH_VENDOR_RADV: u8 = 2;
/// Vendor bit for Mesa Lavapipe.
pub const TORCH_VENDOR_LAVAPIPE: u8 = 4;

/// Supported PyTorch CUDA wheel/build ABI lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TorchCudaBuild {
    /// Legacy CUDA 11.8 ABI (`cu118`).
    Cu118Legacy = 0,
    /// CUDA 12.4 ABI (`cu124`).
    Cu124 = 1,
    /// CUDA 12.8 ABI (`cu128`).
    Cu128 = 2,
    /// CUDA 13.0 ABI (`cu130`).
    Cu130 = 3,
}

impl TorchCudaBuild {
    /// Minimum driver CUDA major version required by this build.
    #[must_use]
    pub const fn min_driver_major(self) -> u8 {
        match self {
            Self::Cu118Legacy => 11,
            Self::Cu124 | Self::Cu128 => 12,
            Self::Cu130 => 13,
        }
    }
}

/// Supported PyTorch tensor scalar dtypes for cache key discrimination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TorchDtype {
    /// 32-bit IEEE float.
    Fp32 = 0,
    /// 16-bit IEEE float.
    Fp16 = 1,
    /// 16-bit brain float.
    Bf16 = 2,
    /// 8-bit signed integer.
    Int8 = 3,
}

/// Validates a PyTorch CUDA dispatch request against driver ABI, compute
/// capability, vendor bit, and compatibility flags.
pub const fn validate_torch_cuda_dispatch(
    build: TorchCudaBuild,
    driver_cuda_major: u8,
    sm_arch: u16,
    has_cu130: bool,
    has_legacy_compat: bool,
    vendor_bit: u8,
) -> Result<(), ConformanceError> {
    if vendor_bit != TORCH_VENDOR_NVIDIA
        && vendor_bit != TORCH_VENDOR_RADV
        && vendor_bit != TORCH_VENDOR_LAVAPIPE
    {
        return Err(ConformanceError::InvalidAllocation {
            reason: "invalid vendor bit for PyTorch dispatch",
        });
    }
    if sm_arch == 0 || sm_arch == u16::MAX {
        return Err(ConformanceError::InvalidAllocation {
            reason: "invalid or poison SM architecture",
        });
    }
    if driver_cuda_major == u8::MAX || driver_cuda_major < build.min_driver_major() {
        return Err(ConformanceError::InvalidAllocation {
            reason: "driver CUDA major version older than PyTorch build requirement",
        });
    }
    match build {
        TorchCudaBuild::Cu130 => {
            if !has_cu130 {
                return Err(ConformanceError::InvalidAllocation {
                    reason: "PyTorch cu130 build requires cu130 symbol exports",
                });
            }
        }
        TorchCudaBuild::Cu118Legacy | TorchCudaBuild::Cu124 | TorchCudaBuild::Cu128 => {
            if !has_legacy_compat {
                return Err(ConformanceError::InvalidAllocation {
                    reason: "legacy PyTorch CUDA 11/12 build requires compatibility layer",
                });
            }
        }
    }
    Ok(())
}

/// Computes an injective packed `u64` kernel-cache key separating CUDA build,
/// SM architecture, Vulkan vendor ICD, dtype, and cooperative-matrix mode.
pub const fn build_kernel_cache_key(
    build: TorchCudaBuild,
    sm_arch: u16,
    vendor_bit: u8,
    dtype: TorchDtype,
    coopmat_enabled: bool,
) -> Result<u64, ConformanceError> {
    if sm_arch == 0 || sm_arch == u16::MAX {
        return Err(ConformanceError::InvalidAllocation {
            reason: "invalid or poison SM architecture for cache key",
        });
    }
    if vendor_bit != TORCH_VENDOR_NVIDIA
        && vendor_bit != TORCH_VENDOR_RADV
        && vendor_bit != TORCH_VENDOR_LAVAPIPE
    {
        return Err(ConformanceError::InvalidAllocation {
            reason: "invalid vendor bit for cache key",
        });
    }
    let effective_coopmat = if vendor_bit == TORCH_VENDOR_LAVAPIPE {
        0u64
    } else {
        coopmat_enabled as u64
    };
    let key = ((build as u64) << 32)
        | ((sm_arch as u64) << 16)
        | ((vendor_bit as u64) << 8)
        | ((dtype as u64) << 1)
        | effective_coopmat;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn torch_dispatch_and_injective_cache_keys() {
        assert!(
            validate_torch_cuda_dispatch(
                TorchCudaBuild::Cu130,
                13,
                89,
                true,
                false,
                TORCH_VENDOR_NVIDIA
            )
            .is_ok()
        );
        assert!(
            validate_torch_cuda_dispatch(
                TorchCudaBuild::Cu130,
                12,
                89,
                true,
                true,
                TORCH_VENDOR_NVIDIA
            )
            .is_err()
        );
        assert!(
            validate_torch_cuda_dispatch(
                TorchCudaBuild::Cu118Legacy,
                13,
                89,
                false,
                true,
                TORCH_VENDOR_NVIDIA
            )
            .is_ok()
        );

        let k_nv = build_kernel_cache_key(
            TorchCudaBuild::Cu130,
            89,
            TORCH_VENDOR_NVIDIA,
            TorchDtype::Fp16,
            true,
        )
        .unwrap();
        let k_radv = build_kernel_cache_key(
            TorchCudaBuild::Cu130,
            89,
            TORCH_VENDOR_RADV,
            TorchDtype::Fp16,
            true,
        )
        .unwrap();
        let k_cu12 = build_kernel_cache_key(
            TorchCudaBuild::Cu128,
            89,
            TORCH_VENDOR_NVIDIA,
            TorchDtype::Fp16,
            true,
        )
        .unwrap();
        assert_ne!(k_nv, k_radv);
        assert_ne!(k_nv, k_cu12);

        let k_llp_on = build_kernel_cache_key(
            TorchCudaBuild::Cu130,
            89,
            TORCH_VENDOR_LAVAPIPE,
            TorchDtype::Fp16,
            true,
        )
        .unwrap();
        assert_eq!(k_llp_on & 1, 0);
    }
}
